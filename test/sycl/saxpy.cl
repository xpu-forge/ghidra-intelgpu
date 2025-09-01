// OpenCL SAXPY kernel for ocloc compilation
// Compile: ocloc compile -file saxpy.cl -device dg2

__kernel void saxpy(__global float* y,
                    __global const float* x,
                    float a,
                    int n) {
    int i = get_global_id(0);
    if (i < n) {
        y[i] = a * x[i] + y[i];
    }
}
