#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface KRWModelLoadResult : NSObject
@property(nonatomic) BOOL loaded;
@property(nonatomic) BOOL exceptionRaised;
@property(nonatomic) uint64_t programHandle;
@property(nonatomic) uint32_t numInputs;
@property(nonatomic) uint32_t numOutputs;
@property(nonatomic) uint64_t loadDurationNS;
@property(nonatomic, copy) NSString *tag;
@property(nonatomic, copy) NSString *modelFilename;
@property(nonatomic, copy) NSString *errorChain;
@property(nonatomic, strong, nullable) NSError *loadError;
/// The IOConnect port the model was loaded through (F2 sel0 calls need the
/// same connection the program handle is bound to).
@property(nonatomic, strong, nullable) id loadConnection;
/// Held loads (loadModelDataHeld:) keep the live model object here until
/// unloadHeldModel: runs; nil for ticket-scheduled loads.
@property(nonatomic, strong, nullable) id modelHandle;
@property(nonatomic, strong, nullable) NSURL *modelURL;
@property(nonatomic, strong, nullable) NSDictionary *modelOptions;
@end

@interface KRWTransport : NSObject

@property(nonatomic, readonly) unsigned int qos;

- (BOOL)startWithError:(NSError **)error;
- (nullable KRWModelLoadResult *)loadModelData:(NSData *)data
                                           tag:(NSString *)tag
                                         error:(NSError **)error;
/// Keeps the program mapped after the load: the caller runs its sel0
/// selector against the handle first and then unloads explicitly, the
/// load → sel0 → unload order lara-f2 uses.  Without this the scheduled
/// 1.5 s visibility unload can recycle the program (and its result buffer)
/// before or while the selector reads it, which returns stale content.
- (nullable KRWModelLoadResult *)loadModelDataHeld:(NSData *)data
                                               tag:(NSString *)tag
                                             error:(NSError **)error;
/// Synchronously unloads a held load.  Returns NO when the program handle
/// stayed nonzero after the unload call.
- (BOOL)unloadHeldModel:(nullable KRWModelLoadResult *)result
                  error:(NSError **)error;
- (BOOL)acknowledgeObservedLoadResult:(KRWModelLoadResult *)result
                                error:(NSError **)error;
- (void)beginBufferedJournal;
- (void)endBufferedJournal;
- (void)beginBatchedJournal;
- (void)checkpointBatchedJournal;
- (void)endBatchedJournal;
- (void)setStopReadRetriesAfterObservedStore:(BOOL)enabled;
- (BOOL)drainPendingUnloadsWithTimeout:(NSTimeInterval)timeout
                                 error:(NSError **)error;

@end

NS_ASSUME_NONNULL_END
