// Exclusive prefix sum (Blelloch scan) within a workgroup using SLM
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 256;
    sycl::queue q;

    int *input = sycl::malloc_shared<int>(N, q);
    int *output = sycl::malloc_shared<int>(N, q);

    for (int i = 0; i < N; i++) input[i] = 1;

    q.submit([&](sycl::handler &h) {
        sycl::local_accessor<int, 1> temp(N, h);

        h.parallel_for(
            sycl::nd_range<1>(N, N),
            [=](sycl::nd_item<1> item) {
                int lid = item.get_local_id(0);
                temp[lid] = input[lid];
                item.barrier(sycl::access::fence_space::local_space);

                // Up-sweep (reduce) phase
                for (int stride = 1; stride < N; stride <<= 1) {
                    int idx = (lid + 1) * (stride << 1) - 1;
                    if (idx < N) {
                        temp[idx] += temp[idx - stride];
                    }
                    item.barrier(sycl::access::fence_space::local_space);
                }

                // Clear last element
                if (lid == 0) temp[N - 1] = 0;
                item.barrier(sycl::access::fence_space::local_space);

                // Down-sweep phase
                for (int stride = N >> 1; stride > 0; stride >>= 1) {
                    int idx = (lid + 1) * (stride << 1) - 1;
                    if (idx < N) {
                        int t = temp[idx - stride];
                        temp[idx - stride] = temp[idx];
                        temp[idx] += t;
                    }
                    item.barrier(sycl::access::fence_space::local_space);
                }

                output[lid] = temp[lid];
            });
    }).wait();

    sycl::free(input, q);
    sycl::free(output, q);
    return 0;
}
