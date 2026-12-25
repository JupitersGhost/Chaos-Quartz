/* Host test build of the boards' mldsa-native: the same parameter set and options as
 * tessa-chaos-watcher/components/cwlink/pq/mldsa/cw_mldsa_config.h (ML-DSA-87, REDUCE_RAM), with
 * only the deterministic/internal API (the signing randomness comes from the test vector). */
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX cw_mldsa
#define MLD_CONFIG_REDUCE_RAM
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "mldsa_native_config.h"
