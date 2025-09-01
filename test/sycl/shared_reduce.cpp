// Workgroup reduction using shared local memory (SLM)
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    constexpr int WG_SIZE = 256;
    sycl::queue q;

    float *input = sycl::malloc_shared<float>(N, q);
    float *output = sycl::malloc_shared<float>(N / WG_SIZE, q);

    for (int i = 0; i < N; i++) {
        input[i] = 1.0f;
    }

    q.submit([&](sycl::handler &h) {
        sycl::local_accessor<float, 1> local_mem(WG_SIZE, h);

        h.parallel_for(
            sycl::nd_range<1>(N, WG_SIZE),
            [=](sycl::nd_item<1> item) {
                int lid = item.get_local_id(0);
                int gid = item.get_global_id(0);
                int group = item.get_group(0);

                local_mem[lid] = input[gid];
                item.barrier(sycl::access::fence_space::local_space);

                for (int s = WG_SIZE / 2; s > 0; s >>= 1) {
                    if (lid < s) {
                        local_mem[lid] += local_mem[lid + s];
                    }
                    item.barrier(sycl::access::fence_space::local_space);
                }

                if (lid == 0) {
                    output[group] = local_mem[0];
                }
            });
    }).wait();

    sycl::free(input, q);
    sycl::free(output, q);
    return 0;
}
