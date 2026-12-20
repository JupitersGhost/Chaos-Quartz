/* ChaosWatcher config for mlkem-native: ML-KEM-1024, encapsulation only
 * (the board never generates or decapsulates ML-KEM keys; Tessa does). */
#define MLK_CONFIG_PARAMETER_SET 1024
#define MLK_CONFIG_NAMESPACE_PREFIX cw_mlkem
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_NO_KEYPAIR_API
#define MLK_CONFIG_NO_DECAPS_API
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if !defined(__ASSEMBLER__)
#include <stdint.h>
#include <stddef.h>
#include "src/sys.h"
int cwlink_randombytes(uint8_t *out, size_t n);
static MLK_INLINE int mlk_randombytes(uint8_t *ptr, size_t len)
{
    return cwlink_randombytes(ptr, len);
}
#endif
#include "mlkem_native_config.h"
