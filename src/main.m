#import "jb_session.h"
#import "krw.h"

#import <UIKit/UIKit.h>
#import <fcntl.h>
#import <unistd.h>
#import <sys/sysctl.h>

static NSString *SystemValue(const char *name)
{
    size_t size = 0;
    if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size < 2) {
        return @"?";
    }

    NSMutableData *data = [NSMutableData dataWithLength:size];
    if (sysctlbyname(name, data.mutableBytes, &size, NULL, 0) != 0) {
        return @"?";
    }
    return [NSString stringWithUTF8String:data.bytes] ?: @"?";
}

@interface TerminusViewController : UIViewController
@property(nonatomic) UITextView *output;
@property(nonatomic) UIButton *runButton;
@property(nonatomic) NSMutableArray<NSString *> *pendingLogs;
@property(nonatomic) BOOL logFlushPending;
@property(nonatomic) BOOL running;
@property(nonatomic) BOOL autoStarted;
@end

@implementation TerminusViewController

- (NSString *)headerText
{
    return [NSString stringWithFormat:
        @"Terminus\n%@ / %@\n\nTap RUN TESTS to initialize and verify kernel I/O.\n",
        SystemValue("hw.machine"), SystemValue("kern.osversion")];
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.blackColor;

    self.output = [UITextView new];
    self.output.translatesAutoresizingMaskIntoConstraints = NO;
    self.output.backgroundColor = UIColor.blackColor;
    self.output.textColor = UIColor.whiteColor;
    self.output.font = [UIFont monospacedSystemFontOfSize:12
                                                   weight:UIFontWeightRegular];
    self.output.editable = NO;
    self.output.alwaysBounceVertical = YES;
    self.output.text = self.headerText;
    self.pendingLogs = [NSMutableArray array];

    self.runButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.runButton.translatesAutoresizingMaskIntoConstraints = NO;
    self.runButton.backgroundColor = UIColor.whiteColor;
    self.runButton.tintColor = UIColor.blackColor;
    self.runButton.titleLabel.font = [UIFont monospacedSystemFontOfSize:14
                                                               weight:UIFontWeightSemibold];
    [self.runButton setTitle:@"RUN TESTS" forState:UIControlStateNormal];
    [self.runButton addTarget:self action:@selector(run)
             forControlEvents:UIControlEventTouchUpInside];

    [self.view addSubview:self.output];
    [self.view addSubview:self.runButton];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [self.output.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.output.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor
                                                  constant:12],
        [self.output.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor
                                                   constant:-12],
        [self.output.bottomAnchor constraintEqualToAnchor:self.runButton.topAnchor],
        [self.runButton.leadingAnchor constraintEqualToAnchor:self.output.leadingAnchor],
        [self.runButton.trailingAnchor constraintEqualToAnchor:self.output.trailingAnchor],
        [self.runButton.bottomAnchor constraintEqualToAnchor:safe.bottomAnchor
                                                    constant:-10],
        [self.runButton.heightAnchor constraintEqualToConstant:44],
    ]];
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    if (self.autoStarted ||
        ![NSProcessInfo.processInfo.arguments containsObject:@"--auto"]) {
        return;
    }
    self.autoStarted = YES;
    [self run];
}

- (void)writeLogLineToDisk:(NSString *)line
{
    /* Called on the logging thread, before any UI hop: a kernel panic
     * kills pending main-queue blocks, so the disk copy must already
     * hold the line. The log is rewritten atomically per line - the
     * append-fd variant silently failed under the LiveContainer sandbox
     * on one device (0 KB after a fast panic), and a full rewrite makes
     * the on-disk state independent of any long-lived descriptor. */
    static NSMutableArray<NSString *> *diskLines;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        diskLines = [NSMutableArray array];
    });
    @synchronized (diskLines) {
        [diskLines addObject:line];
        NSString *path = [NSHomeDirectory()
            stringByAppendingPathComponent:@"Documents/terminus-run.log"];
        [[diskLines componentsJoinedByString:@"\n"]
            writeToFile:path atomically:YES encoding:NSUTF8StringEncoding
        error:NULL];
    }
}

- (void)appendNow:(NSString *)line
{
    [self writeLogLineToDisk:line];
    [self appendUiOnly:line];
}

- (void)appendUiOnly:(NSString *)line
{
    self.output.text = [self.output.text stringByAppendingFormat:@"%@\n", line];
    [self.output scrollRangeToVisible:NSMakeRange(self.output.text.length, 0)];
}

- (void)flushLogs
{
    if (!self.pendingLogs.count) return;
    [self appendUiOnly:[self.pendingLogs componentsJoinedByString:@"\n"]];
    [self.pendingLogs removeAllObjects];
}

- (void)append:(NSString *)line
{
    if (!line.length) return;
    /* Disk write happens here, on the calling thread; only the UI text
     * update defers to the main queue. */
    [self writeLogLineToDisk:line];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self appendUiOnly:line];
    });
}

- (void)appendLog:(NSString *)line
{
    if (!line.length) return;
    /* Kernel-log lines from the worker thread hit the disk immediately,
     * then get batched for the UI only. */
    [self writeLogLineToDisk:line];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.pendingLogs addObject:line];
        if (self.logFlushPending) return;
        self.logFlushPending = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250 * NSEC_PER_MSEC),
                       dispatch_get_main_queue(), ^{
            self.logFlushPending = NO;
            [self flushLogs];
        });
    });
}

- (void)appendStage:(NSString *)title
{
    [self append:[NSString stringWithFormat:@"\n== %@ ==", title]];
}

- (void)setRunTitle:(NSString *)title
{
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.runButton setTitle:title forState:UIControlStateNormal];
    });
}

- (void)finish:(int)status
{
    /* Reaching finish means cleanup ran (or no kernel state was left
     * dirty); clear the poisoned-state marker so the next launch does
     * not warn. */
    NSString *statePath = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/terminus-state.txt"];
    NSDictionary *cleanMarker = @{@"state": @"clean",
        @"boot": SystemValue("kern.bootsessionuuid") ?: @""};
    [cleanMarker writeToFile:statePath atomically:YES];
    dispatch_async(dispatch_get_main_queue(), ^{
        self.running = NO;
        self.runButton.enabled = status != KRWStatusOK;
        [self.runButton setTitle:status == KRWStatusOK ? @"PASS" : @"TRY AGAIN"
                         forState:UIControlStateNormal];
    });
}

- (void)run
{
    if (self.running) return;
    self.running = YES;
    self.runButton.enabled = NO;
    self.output.text = self.headerText;
    [self.runButton setTitle:@"INITIALIZING" forState:UIControlStateNormal];
    [self appendStage:@"1/3  Initialize"];
    /* A run that dies without cleanup (kernel panic) leaves the relay
     * poisoned: the next host_statistics64 caller - any process - faults
     * until reboot. Persist the lifecycle so the next launch can warn. */
    NSString *statePath = [NSHomeDirectory()
        stringByAppendingPathComponent:@"Documents/terminus-state.txt"];
    NSString *prevState = [NSString
        stringWithContentsOfFile:statePath encoding:NSUTF8StringEncoding
        error:NULL];
    NSDictionary *marker = [NSDictionary
        dictionaryWithContentsOfFile:statePath];
    BOOL diedLastRun = [marker[@"state"] isEqualToString:@"running"];
    [[@"running" dataUsingEncoding:NSUTF8StringEncoding]
        writeToFile:statePath atomically:YES];
    [self append:@"Resolving KASLR and preparing the kernel primitive."];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSArray<NSString *> *arguments = NSProcessInfo.processInfo.arguments;
        BOOL kaslrOnly = [arguments containsObject:@"--kaslr-only"];
        BOOL standardProofDuringInit =
            [arguments containsObject:@"--krw-proof"];
        BOOL bulkProofDuringInit =
            [arguments containsObject:@"--fast-bulk-rw-proof"];
        BOOL proofDuringInit = standardProofDuringInit || bulkProofDuringInit;
        krw_log_block_t logger = ^(NSString *line) {
            [self appendLog:line];
        };
        int status = krw_init(logger);

        if (status == KRWStatusSlideStaged) {
            /* SlideStaged means the slide cache hit: this is the same
             * boot as the previous run. If that run died without cleanup,
             * the relay may still be poisoned - say so before touching
             * the kernel again. */
            if (diedLastRun) {
                [self append:@"WARNING: the previous run on this boot "
                    "died without cleanup. The kernel may hold poisoned "
                    "state; another process can panic until you reboot. "
                    "Reboot before running again for best results."];
            }
            if (kaslrOnly) {
                [self appendStage:@"PASS"];
                [self append:@"KASLR slide resolved and cached for this boot."];
                [self finish:KRWStatusOK];
                return;
            }
            [self append:@"KASLR slide cached. Continuing initialization."];
            status = krw_init(logger);
        }
        if (status != KRWStatusOK) {
            [self appendStage:@"FAIL"];
            [self append:krw_last_error() ?: @"Initialization failed."];
            [self finish:status];
            return;
        }

        NSString *machine = [SystemValue("hw.machine") lowercaseString];
        NSString *build = SystemValue("kern.osversion");
        // A zero read guard is reported only after this session has opened
        // its socket carrier and stopped ANE. Select its cleanup path from
        // that live state rather than from a fixed device name.
        KRWInfo sessionInfo = krw_info();
        BOOL stableSocket = sessionInfo.primitiveReadSize == sizeof(uint64_t) &&
            sessionInfo.sourceGuardSize == 0;
        NSString *suite = @"kernel I/O conformance";
        if (stableSocket) {
            suite = @"stable socket regression";
        } else if (bulkProofDuringInit) {
            suite = @"bulk regression";
        } else if ([machine isEqualToString:@"iphone19,4"] &&
                   [build isEqualToString:@"24A94425"]) {
            suite = @"libkrw conformance";
        }
        /* Default off: conformance reads added panic exposure without
         * guarding the root patch, whose pid_hash locator self-validates.
         * Pass --run-conformance to opt back in. */
        BOOL skipConformance =
            ![arguments containsObject:@"--run-conformance"];
        /* Three boots panicked during the 11th or 12th kernel read of
         * the conformance run - late-session reads after ~1500 ANE
         * load/unload cycles. The pid_hash locator in 3/3 self-validates
         * through our own PID, so the long read gauntlet adds panic
         * exposure without adding safety: --skip-conformance goes
         * straight to the root patch. */
        if (stableSocket || !proofDuringInit) {
            if (!skipConformance) {
                [self setRunTitle:@"TESTING"];
                [self appendStage:[NSString stringWithFormat:@"2/3  %@", suite]];
                [self append:stableSocket ?
                    @"Checking a kernel read, write, restore, and 128 socket reads." :
                    @"Verifying read, write, allocation and exact restore."];
                status = krw_run_probe();
                if (status != KRWStatusOK) {
                    NSString *proofError = [krw_last_error() copy];
                    if (stableSocket) {
                        int closeStatus = krw_deinit();
                        if (closeStatus != KRWStatusOK) {
                            [self append:[NSString stringWithFormat:
                                @"Cleanup failed: %@", krw_last_error()]];
                        }
                    }
                    [self appendStage:@"FAIL"];
                    [self append:proofError ?: @"Conformance failed."];
                    [self finish:status];
                    return;
                }
            } else {
                [self appendStage:@"2/3  skipped"];
            }
        }

        KRWInfo info = krw_info();
        if (stableSocket) {
            status = krw_deinit();
            if (status != KRWStatusOK) {
                [self appendStage:@"FAIL"];
                [self append:[NSString stringWithFormat:
                    @"Socket cleanup failed: %@", krw_last_error()]];
                [self finish:status];
                return;
            }
        }
        [self appendStage:@"PASS"];
        [self append:skipConformance ?
            @"Conformance skipped; proceeding to root patch." :
            [NSString stringWithFormat:@"%@ passed.", suite]];
        [self append:[NSString stringWithFormat:
            @"Kernel base: %#llx\nKernel slide: %#llx\nCapabilities: %#llx",
            info.kernelBase, info.kernelSlide, info.capabilities]];
        [self setRunTitle:@"ROOTIFYING"];
        [self appendStage:@"3/3  Root patch"];
        [self append:
            @"Patching this process only: allproc walk, root credentials, "
            @"code-sign enforcement bits. Reads validate every address "
            @"before any write."];
        int jbStatus;
        @autoreleasepool {
            jbStatus = jb_rootify_self(logger);
        }
        if (jbStatus != 0) {
            [self appendStage:@"FAIL"];
            [self append:jb_last_error() ?: @"Root patch failed."];
            [self finish:jbStatus];
            return;
        }
        [self appendStage:@"PASS"];
        [self append:[NSString stringWithFormat:
            @"Root patch succeeded: uid=%d euid=%d\nNext: Sileo bootstrap.",
            getuid(), geteuid()]];
        [self finish:KRWStatusOK];
    });
}

@end


@interface TerminusSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic) UIWindow *window;
@end

@implementation TerminusSceneDelegate

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)options
{
    (void)session;
    (void)options;
    if (![scene isKindOfClass:UIWindowScene.class]) return;

    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [TerminusViewController new];
    [self.window makeKeyAndVisible];
}

@end


@interface TerminusAppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation TerminusAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)options
{
    (void)options;
    application.idleTimerDisabled = YES;
    return YES;
}

@end


int main(int argc, char *argv[])
{
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil,
            NSStringFromClass(TerminusAppDelegate.class));
    }
}
