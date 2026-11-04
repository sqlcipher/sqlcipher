FROM gcr.io/oss-fuzz-base/base-builder
RUN apt-get update && apt-get install -y make autoconf automake libtool curl tcl zlib1g-dev tcl-dev

# clone and build openssl under /src/openssl
RUN git clone --depth 1 --branch openssl-3.5.9 https://github.com/openssl/openssl.git $SRC/openssl \
    && cd $SRC/openssl && ./config no-shared --prefix=$SRC/openssl && make -j$(nproc)

# copy full source tree to /src/sqlcipher
COPY . $SRC/sqlcipher
# tell helper.py where to locate the workign directory relative to $SRC
WORKDIR sqlcipher

# copy ossfuzz stuff up to root of $SRC
COPY .clusterfuzzlite/build.sh .clusterfuzzlite/*.dict $SRC/
