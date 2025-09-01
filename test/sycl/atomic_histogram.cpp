// Atomic histogram — tests atomic operations
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 4096;
    constexpr int BINS = 256;
    sycl::queue q;

    int *data = sycl::malloc_shared<int>(N, q);
    int *hist = sycl::malloc_shared<int>(BINS, q);

    for (int i = 0; i < N; i++) data[i] = i % BINS;
    for (int i = 0; i < BINS; i++) hist[i] = 0;

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        int bin = data[i];
        sycl::atomic_ref<int, sycl::memory_order::relaxed,
            sycl::memory_scope::device,
            sycl::access::address_space::global_space> ref(hist[bin]);
        ref.fetch_add(1);
    }).wait();

    sycl::free(data, q);
    sycl::free(hist, q);
    return 0;
}
