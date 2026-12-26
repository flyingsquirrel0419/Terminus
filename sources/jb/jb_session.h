#ifndef JB_SESSION_H
#define JB_SESSION_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^jb_log_block_t)(NSString *line);

/// Patches the calling process only: root credentials, code-sign
/// enforcement bits, and the per-map invalid-code permissions, using the
/// initialized Terminus kernel read/write session. Every kernel address is
/// validated by reads before any write is issued, and a validation failure
/// aborts the stage without writing anything.
///
/// Returns 0 on success (getuid() will then be 0). On failure returns a
/// nonzero stage code and leaves the process unmodified.
FOUNDATION_EXPORT int jb_rootify_self(jb_log_block_t _Nullable logger);

FOUNDATION_EXPORT NSString *jb_last_error(void);

NS_ASSUME_NONNULL_END

#endif /* JB_SESSION_H */
