// F2 carrier: lara-f2's ANE-compute read/write design (GPL-3.0, Terminus credits
// preserved).  A 21-op compute model reads *(u64*)T inside the ANE program and
// returns the value in the IOConnect out-buffer - no host_statistics64 record,
// no relay windows, no statistics-write hazards.  One model load per operation.
#import <Foundation/Foundation.h>
#import <mach/mach.h>

NS_ASSUME_NONNULL_BEGIN

@interface KRWF2Carrier : NSObject

/// Loads the h16 F2 templates from the app bundle.  Returns NO when the
/// templates or the ANEDriver user client are unavailable.
- (BOOL)prepareWithError:(NSError ** _Nullable)error;

/// kread64: loads the patched read model for T, runs the sel0 call, and
/// returns out+0x80 - C (the target's content).  ~3-5 ms.  headerVA is the
/// runtime address of the kernel fileset mach-o header; its first qword
/// (0x0100000cfeedfacf) calibrates the read constant on first use.
- (BOOL)read64AtAddress:(uint64_t)T
                  value:(uint64_t *)value
               headerVA:(uint64_t)headerVA
          programLoader:(uint64_t (^)(NSData *model, NSString *tag,
                                                 NSError ** _Nullable error))loader
                  error:(NSError ** _Nullable)error;

/// kwrite64: loads the patched write model for (T, V) and runs the sel0 call.
- (BOOL)write64AtAddress:(uint64_t)T
                   value:(uint64_t)V
           programLoader:(uint64_t (^)(NSData *model, NSString *tag,
                                                  NSError ** _Nullable error))loader
                   error:(NSError ** _Nullable)error;

@end

NS_ASSUME_NONNULL_END
