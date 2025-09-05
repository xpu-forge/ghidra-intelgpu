// Scatter-gather memory access pattern
// Gather: read from random indices; Scatter: write to random indices
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 4096;
    sycl::queue q;

    float *src = sycl::malloc_shared<float>(N, q);
    float *dst = sycl::malloc_shared<float>(N, q);
    int *gather_idx = sycl::malloc_shared<int>(N, q);
    int *scatter_idx = sycl::malloc_shared<int>(N, q);

    // Initialize source data and pseudo-random index mappings
    for (int i = 0; i < N; i++) {
        src[i] = static_cast<float>(i);
        dst[i] = 0.0f;
        gather_idx[i] = (i * 2654435761u) % N;  // Knuth multiplicative hash
        scatter_idx[i] = (i * 2246822519u) % N;
    }

    // Gather phase: coalesced write, random read
    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        dst[i] = src[gather_idx[i]];
    }).wait();

    // Scatter phase: coalesced read, random write (no conflicts for permutation)
    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        dst[scatter_idx[i]] = src[i];
    }).wait();

    sycl::free(src, q);
    sycl::free(dst, q);
    sycl::free(gather_idx, q);
    sycl::free(scatter_idx, q);
    return 0;
}
