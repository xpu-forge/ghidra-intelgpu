// Simple vector addition: c = a + b
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    sycl::queue q;

    int *a = sycl::malloc_shared<int>(N, q);
    int *b = sycl::malloc_shared<int>(N, q);
    int *c = sycl::malloc_shared<int>(N, q);

    for (int i = 0; i < N; i++) {
        a[i] = i;
        b[i] = i * 2;
    }

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        c[i] = a[i] + b[i];
    }).wait();

    sycl::free(a, q);
    sycl::free(b, q);
    sycl::free(c, q);
    return 0;
}
