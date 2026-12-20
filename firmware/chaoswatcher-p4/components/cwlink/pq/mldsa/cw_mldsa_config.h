/* ChaosWatcher config for mldsa-native: ML-DSA-87 identity key (keypair from
 * a stored 32-byte seed), sign and verify. REDUCE_RAM keeps signing stack
 * small enough for a normal task. */
#define MLD_CONFIG_PARAMETER_SET 87
#define MLD_CONFIG_NAMESPACE_PREFIX cw_mldsa
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_REDUCE_RAM
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stdint.h>
#include <stddef.h>
#include "src/sys.h"
int cwlink_randombytes(uint8_t *out, size_t n);
static MLD_INLINE int mld_randombytes(uint8_t *ptr, size_t len)
{
    return cwlink_randombytes(ptr, len);
}
#endif
#include "mldsa_native_config.h"
