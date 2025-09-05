// 5-point stencil (Jacobi iteration) on a 2D grid
// Each thread reads center + 4 neighbors (up, down, left, right)
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 128;
    constexpr int ITERS = 10;
    sycl::queue q;

    float *grid_a = sycl::malloc_shared<float>(N * N, q);
    float *grid_b = sycl::malloc_shared<float>(N * N, q);

    for (int i = 0; i < N * N; i++) {
        grid_a[i] = 0.0f;
        grid_b[i] = 0.0f;
    }
    // Set a hot center
    grid_a[(N / 2) * N + N / 2] = 1000.0f;

    float *src = grid_a;
    float *dst = grid_b;

    for (int iter = 0; iter < ITERS; iter++) {
        q.parallel_for(sycl::range<2>(N, N), [=](sycl::id<2> idx) {
            int y = idx[0];
            int x = idx[1];

            if (y == 0 || y == N - 1 || x == 0 || x == N - 1) {
                dst[y * N + x] = src[y * N + x];
                return;
            }

            float center = src[y * N + x];
            float up     = src[(y - 1) * N + x];
            float down   = src[(y + 1) * N + x];
            float left   = src[y * N + (x - 1)];
            float right  = src[y * N + (x + 1)];

            dst[y * N + x] = 0.2f * (center + up + down + left + right);
        }).wait();

        // Swap pointers
        float *tmp = src;
        src = dst;
        dst = tmp;
    }

    sycl::free(grid_a, q);
    sycl::free(grid_b, q);
    return 0;
}
