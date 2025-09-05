// Multi-stage reduction: workgroup SLM reduce then atomic global reduce
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 4096;
    constexpr int WG_SIZE = 256;
    sycl::queue q;

    float *input = sycl::malloc_shared<float>(N, q);
    float *result = sycl::malloc_shared<float>(1, q);

    for (int i = 0; i < N; i++) input[i] = 1.0f;
    result[0] = 0.0f;

    q.submit([&](sycl::handler &h) {
        sycl::local_accessor<float, 1> local_mem(WG_SIZE, h);

        h.parallel_for(
            sycl::nd_range<1>(N, WG_SIZE),
            [=](sycl::nd_item<1> item) {
                int lid = item.get_local_id(0);
                int gid = item.get_global_id(0);

                // Load into SLM
                local_mem[lid] = input[gid];
                item.barrier(sycl::access::fence_space::local_space);

                // Tree reduction within workgroup
                for (int s = WG_SIZE / 2; s > 0; s >>= 1) {
                    if (lid < s) {
                        local_mem[lid] += local_mem[lid + s];
                    }
                    item.barrier(sycl::access::fence_space::local_space);
                }

                // Workgroup leader atomically adds to global result
                if (lid == 0) {
                    sycl::atomic_ref<float,
                        sycl::memory_order::relaxed,
                        sycl::memory_scope::device,
                        sycl::access::address_space::global_space> ref(result[0]);
                    ref.fetch_add(local_mem[0]);
                }
            });
    }).wait();

    sycl::free(input, q);
    sycl::free(result, q);
    return 0;
}
