// Double precision math: sin, cos, exp, log, sqrt on fp64
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    sycl::queue q;

    double *input = sycl::malloc_shared<double>(N, q);
    double *out_sin = sycl::malloc_shared<double>(N, q);
    double *out_cos = sycl::malloc_shared<double>(N, q);
    double *out_exp = sycl::malloc_shared<double>(N, q);
    double *out_log = sycl::malloc_shared<double>(N, q);
    double *out_sqrt = sycl::malloc_shared<double>(N, q);

    for (int i = 0; i < N; i++) {
        input[i] = 0.001 * static_cast<double>(i + 1);
    }

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        double x = input[i];
        out_sin[i]  = sycl::sin(x);
        out_cos[i]  = sycl::cos(x);
        out_exp[i]  = sycl::exp(x);
        out_log[i]  = sycl::log(x);
        out_sqrt[i] = sycl::sqrt(x);
    }).wait();

    sycl::free(input, q);
    sycl::free(out_sin, q);
    sycl::free(out_cos, q);
    sycl::free(out_exp, q);
    sycl::free(out_log, q);
    sycl::free(out_sqrt, q);
    return 0;
}
