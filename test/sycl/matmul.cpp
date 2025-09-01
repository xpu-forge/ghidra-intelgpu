// Matrix multiplication: C = A * B (naive)
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 64;
    sycl::queue q;

    float *A = sycl::malloc_shared<float>(N * N, q);
    float *B = sycl::malloc_shared<float>(N * N, q);
    float *C = sycl::malloc_shared<float>(N * N, q);

    for (int i = 0; i < N * N; i++) {
        A[i] = 1.0f;
        B[i] = 2.0f;
        C[i] = 0.0f;
    }

    q.parallel_for(sycl::range<2>(N, N), [=](sycl::id<2> idx) {
        int row = idx[0];
        int col = idx[1];
        float sum = 0.0f;
        for (int k = 0; k < N; k++) {
            sum += A[row * N + k] * B[k * N + col];
        }
        C[row * N + col] = sum;
    }).wait();

    sycl::free(A, q);
    sycl::free(B, q);
    sycl::free(C, q);
    return 0;
}
