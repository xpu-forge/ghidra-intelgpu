// Matrix transpose using SLM to avoid uncoalesced global writes
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 64;
    constexpr int TILE = 16;
    sycl::queue q;

    float *src = sycl::malloc_shared<float>(N * N, q);
    float *dst = sycl::malloc_shared<float>(N * N, q);

    for (int i = 0; i < N * N; i++) {
        src[i] = static_cast<float>(i);
        dst[i] = 0.0f;
    }

    q.submit([&](sycl::handler &h) {
        sycl::local_accessor<float, 2> tile({TILE, TILE}, h);

        h.parallel_for(
            sycl::nd_range<2>({N, N}, {TILE, TILE}),
            [=](sycl::nd_item<2> item) {
                int gr = item.get_group(0);
                int gc = item.get_group(1);
                int lr = item.get_local_id(0);
                int lc = item.get_local_id(1);

                // Read tile row-wise (coalesced) into SLM
                int srcRow = gr * TILE + lr;
                int srcCol = gc * TILE + lc;
                tile[lr][lc] = src[srcRow * N + srcCol];

                item.barrier(sycl::access::fence_space::local_space);

                // Write tile column-wise (transposed) — coalesced in output
                int dstRow = gc * TILE + lr;
                int dstCol = gr * TILE + lc;
                dst[dstRow * N + dstCol] = tile[lc][lr];
            });
    }).wait();

    sycl::free(src, q);
    sycl::free(dst, q);
    return 0;
}
