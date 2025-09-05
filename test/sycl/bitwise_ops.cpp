// Bitwise operations: AND, OR, XOR, NOT, SHL, SHR, popcount, clz, bit tricks
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    sycl::queue q;

    uint32_t *a = sycl::malloc_shared<uint32_t>(N, q);
    uint32_t *b = sycl::malloc_shared<uint32_t>(N, q);
    uint32_t *out = sycl::malloc_shared<uint32_t>(N * 8, q);

    for (int i = 0; i < N; i++) {
        a[i] = static_cast<uint32_t>(i * 0xDEAD + 0xBEEF);
        b[i] = static_cast<uint32_t>(i * 0xCAFE + 0xBABE);
    }

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        uint32_t va = a[i];
        uint32_t vb = b[i];
        int base = i * 8;

        out[base + 0] = va & vb;           // AND
        out[base + 1] = va | vb;           // OR
        out[base + 2] = va ^ vb;           // XOR
        out[base + 3] = ~va;               // NOT
        out[base + 4] = va << (vb & 0x1F); // SHL
        out[base + 5] = va >> (vb & 0x1F); // SHR
        out[base + 6] = sycl::popcount(va); // popcount

        // Bit reverse via manual swap
        uint32_t rev = va;
        rev = ((rev & 0x55555555) << 1)  | ((rev & 0xAAAAAAAA) >> 1);
        rev = ((rev & 0x33333333) << 2)  | ((rev & 0xCCCCCCCC) >> 2);
        rev = ((rev & 0x0F0F0F0F) << 4)  | ((rev & 0xF0F0F0F0) >> 4);
        rev = ((rev & 0x00FF00FF) << 8)  | ((rev & 0xFF00FF00) >> 8);
        rev = (rev << 16) | (rev >> 16);
        out[base + 7] = rev;               // bit reverse
    }).wait();

    sycl::free(a, q);
    sycl::free(b, q);
    sycl::free(out, q);
    return 0;
}
