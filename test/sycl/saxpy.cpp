// SAXPY: y = a*x + y (Single-precision A*X Plus Y)
// Compile: icpx -fsycl -fsycl-targets=spir64_gen -Xs "-device dg2" saxpy.cpp -o saxpy_dg2.bin
// Or: ocloc compile -file saxpy.cl -device dg2

#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    float a = 2.0f;

    sycl::queue q;
    float *x = sycl::malloc_shared<float>(N, q);
    float *y = sycl::malloc_shared<float>(N, q);

    for (int i = 0; i < N; i++) {
        x[i] = static_cast<float>(i);
        y[i] = static_cast<float>(i * 2);
    }

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        y[i] = a * x[i] + y[i];
    }).wait();

    sycl::free(x, q);
    sycl::free(y, q);
    return 0;
}
