// Sub-group (warp-level) reduction using sycl::sub_group
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    constexpr int WG_SIZE = 256;
    sycl::queue q;

    float *input = sycl::malloc_shared<float>(N, q);
    float *output = sycl::malloc_shared<float>(N / WG_SIZE, q);

    for (int i = 0; i < N; i++) input[i] = 1.0f;
    for (int i = 0; i < N / WG_SIZE; i++) output[i] = 0.0f;

    q.submit([&](sycl::handler &h) {
        sycl::local_accessor<float, 1> local_mem(WG_SIZE, h);

        h.parallel_for(
            sycl::nd_range<1>(N, WG_SIZE),
            [=](sycl::nd_item<1> item) {
                int lid = item.get_local_id(0);
                int group = item.get_group(0);
                sycl::sub_group sg = item.get_sub_group();

                float val = input[item.get_global_id(0)];

                // Sub-group reduction via shuffle_down
                for (int offset = sg.get_local_range()[0] / 2; offset > 0; offset >>= 1) {
                    val += sycl::shift_group_left(sg, val, offset);
                }

                // First lane of each sub-group writes to SLM
                if (sg.get_local_id()[0] == 0) {
                    local_mem[sg.get_group_id()[0]] = val;
                }
                item.barrier(sycl::access::fence_space::local_space);

                // First sub-group reduces the partial sums
                int num_sgs = WG_SIZE / sg.get_local_range()[0];
                if (sg.get_group_id()[0] == 0 && lid < num_sgs) {
                    val = local_mem[lid];
                    for (int offset = sg.get_local_range()[0] / 2; offset > 0; offset >>= 1) {
                        val += sycl::shift_group_left(sg, val, offset);
                    }
                    if (lid == 0) output[group] = val;
                }
            });
    }).wait();

    sycl::free(input, q);
    sycl::free(output, q);
    return 0;
}
