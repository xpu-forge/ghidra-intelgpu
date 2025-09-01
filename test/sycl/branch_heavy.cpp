// Branch-heavy kernel to test divergent control flow
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    sycl::queue q;

    int *data = sycl::malloc_shared<int>(N, q);
    int *result = sycl::malloc_shared<int>(N, q);

    for (int i = 0; i < N; i++) {
        data[i] = i;
    }

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> idx) {
        int i = idx[0];
        int val = data[i];
        int out = 0;

        if (val % 7 == 0) {
            out = val * 3 + 1;
        } else if (val % 5 == 0) {
            out = val * 2 - 1;
        } else if (val % 3 == 0) {
            out = val + 42;
        } else if (val % 2 == 0) {
            out = val >> 1;
        } else {
            out = val;
        }

        // Nested branches
        if (out > 100) {
            if (out > 500) {
                out = out - 500;
            } else {
                out = out * 2;
            }
        }

        result[i] = out;
    }).wait();

    sycl::free(data, q);
    sycl::free(result, q);
    return 0;
}
