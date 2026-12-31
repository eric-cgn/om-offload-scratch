# The toolchain that builds the kernels: GCC for bare-metal ARM and Python for tools/ommod.py
FROM debian:trixie-slim
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
        gcc-arm-none-eabi libnewlib-arm-none-eabi make python3 >/dev/null \
    && rm -rf /var/lib/apt/lists/*
