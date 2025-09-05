// Tiled matrix multiply using shared local memory (SLM)
// C = A * B with 16x16 tiles for better cache reuse
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 64;
    constexpr int TILE = 16;
    sycl::queue q;

    float *A = sycl::malloc_shared<float>(N * N, q);
    float *B = sycl::malloc_shared<float>(N * N, q);
    float *C = sycl::malloc_shared<float>(N * N, q);

    for (int i = 0; i < N * N; i++) {
        A[i] = 1.0f;
        B[i] = 2.0f;
        C[i] = 0.0f;
    }

    q.submit([&](sycl::handler &h) {
        sycl::local_accessor<float, 2> tileA({TILE, TILE}, h);
        sycl::local_accessor<float, 2> tileB({TILE, TILE}, h);

        h.parallel_for(
            sycl::nd_range<2>({N, N}, {TILE, TILE}),
            [=](sycl::nd_item<2> item) {
                int row = item.get_global_id(0);
                int col = item.get_global_id(1);
                int lr = item.get_local_id(0);
                int lc = item.get_local_id(1);

                float sum = 0.0f;
                for (int t = 0; t < N / TILE; t++) {
                    tileA[lr][lc] = A[row * N + t * TILE + lc];
                    tileB[lr][lc] = B[(t * TILE + lr) * N + col];
                    item.barrier(sycl::access::fence_space::local_space);

                    for (int k = 0; k < TILE; k++) {
                        sum += tileA[lr][k] * tileB[k][lc];
                    }
                    item.barrier(sycl::access::fence_space::local_space);
                }
                C[row * N + col] = sum;
            });
    }).wait();

    sycl::free(A, q);
    sycl::free(B, q);
    sycl::free(C, q);
    return 0;
}
