// Math-intensive kernel — tests MATH pipe (sin, cos, exp, log, sqrt, rsq)
#include <sycl/sycl.hpp>

int main() {
    constexpr int N = 1024;
    sycl::queue q;

    float *input = sycl::malloc_shared<float>(N, q);
    float *output = sycl::malloc_shared<float>(N, q);

    for (int i = 0; i < N; i++) {
        input[i] = static_cast<float>(i + 1) * 0.01f;
    }

    q.parallel_for(sycl::range<1>(N), [=](sycl::id<1> i) {
        float x = input[i];
        float s = sycl::sin(x);
        float c = sycl::cos(x);
        float e = sycl::exp(x);
        float l = sycl::log(x + 1.0f);
        float sq = sycl::sqrt(x);
        float rs = sycl::rsqrt(x + 0.001f);
        output[i] = s * c + e * l + sq * rs;
    }).wait();

    sycl::free(input, q);
    sycl::free(output, q);
    return 0;
}
