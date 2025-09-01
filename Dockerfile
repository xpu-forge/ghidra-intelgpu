# Dockerfile for compiling Intel GPU test kernels
# Uses Intel oneAPI Base Toolkit for DPC++/SYCL compiler and ocloc
#
# Usage:
#   docker build -t intelgpu-kernels .
#   docker run --rm -v $(pwd)/test:/output intelgpu-kernels

FROM intel/oneapi-basekit:latest

WORKDIR /workspace

# Copy SYCL source files
COPY test/sycl/ /workspace/sycl/

# Compile SYCL kernels for DG2 (Xe-HPG / Arc Alchemist)
RUN cd /workspace/sycl && \
    for f in *.cpp; do \
        if [ -f "$f" ]; then \
            name="${f%.cpp}"; \
            echo "Compiling $f for DG2..."; \
            icpx -fsycl -fsycl-targets=spir64_gen \
                -Xs "-device dg2" \
                "$f" -o "/workspace/${name}_dg2.bin" 2>/dev/null || \
                echo "Failed to compile $f"; \
        fi \
    done

# Also compile with ocloc for any OpenCL kernels
RUN cd /workspace/sycl && \
    for f in *.cl; do \
        if [ -f "$f" ]; then \
            echo "Compiling $f with ocloc for DG2..."; \
            ocloc compile -file "$f" -device dg2 -out_dir /workspace/ 2>/dev/null || \
                echo "Failed to compile $f with ocloc"; \
        fi \
    done

# Copy compiled kernels to output
CMD cp /workspace/*.bin /output/kernels/ 2>/dev/null; \
    echo "Compiled kernels copied to /output/kernels/"
