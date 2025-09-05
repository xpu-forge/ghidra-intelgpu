// Simple 3x3 convolution on a 2D grid
// Each work-item computes one output pixel using a 3x3 stencil
#include <sycl/sycl.hpp>

int main() {
    constexpr int W = 64;
    constexpr int H = 64;
    sycl::queue q;

    float *in = sycl::malloc_shared<float>(W * H, q);
    float *out = sycl::malloc_shared<float>(W * H, q);
    float *kern = sycl::malloc_shared<float>(9, q);

    for (int i = 0; i < W * H; i++) in[i] = static_cast<float>(i % 256);
    for (int i = 0; i < W * H; i++) out[i] = 0.0f;

    // Simple edge-detection kernel
    float k[9] = {-1, -1, -1, -1, 8, -1, -1, -1, -1};
    for (int i = 0; i < 9; i++) kern[i] = k[i];

    q.parallel_for(sycl::range<2>(H, W), [=](sycl::id<2> idx) {
        int y = idx[0];
        int x = idx[1];

        // Skip border pixels
        if (y == 0 || y == H - 1 || x == 0 || x == W - 1) {
            out[y * W + x] = 0.0f;
            return;
        }

        float sum = 0.0f;
        for (int ky = -1; ky <= 1; ky++) {
            for (int kx = -1; kx <= 1; kx++) {
                sum += in[(y + ky) * W + (x + kx)] * kern[(ky + 1) * 3 + (kx + 1)];
            }
        }
        out[y * W + x] = sum;
    }).wait();

    sycl::free(in, q);
    sycl::free(out, q);
    sycl::free(kern, q);
    return 0;
}
