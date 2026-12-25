/* Host test build of the boards' mlkem-native: the same parameter set and options as
 * tessa-chaos-watcher/components/cwlink/pq/mlkem/cw_mlkem_config.h, but with the key-pair and
 * decapsulation APIs switched on so NIST's keyGen and decap vectors can run too, and only the
 * deterministic (derand) API, so no random source is needed. No native (assembly) backend: the
 * boards build the portable C code, so this does too. */
#define MLK_CONFIG_PARAMETER_SET 1024
#define MLK_CONFIG_NAMESPACE_PREFIX cw_mlkem
#define MLK_CONFIG_NO_RANDOMIZED_API
#include "mlkem_native_config.h"
