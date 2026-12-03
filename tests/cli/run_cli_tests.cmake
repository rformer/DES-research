# run_cli_tests.cmake - End-to-end tests for descli (SPEC §10.1, "CLI").
#
#   cmake -DDESCLI=<path to descli> -DWORK=<scratch dir> [-DHAS_TRACE=ON]
#         -P run_cli_tests.cmake

if(NOT DESCLI OR NOT WORK)
    message(FATAL_ERROR "pass -DDESCLI=... and -DWORK=...")
endif()

file(REMOVE_RECURSE "${WORK}")
file(MAKE_DIRECTORY "${WORK}")
set_property(GLOBAL PROPERTY CLI_FAILURES 0)
set_property(GLOBAL PROPERTY CLI_CHECKS 0)

function(fail msg)
    get_property(n GLOBAL PROPERTY CLI_FAILURES)
    math(EXPR n "${n} + 1")
    set_property(GLOBAL PROPERTY CLI_FAILURES ${n})
    message(SEND_ERROR "FAIL: ${msg}")
endfunction()

function(count_check)
    get_property(n GLOBAL PROPERTY CLI_CHECKS)
    math(EXPR n "${n} + 1")
    set_property(GLOBAL PROPERTY CLI_CHECKS ${n})
endfunction()

# run(<name> <expected exit code> [IN file] [OUT file] ARGS ...)
# Sets RUN_OUT (stdout, when OUT is not given) and RUN_ERR in the caller.
function(run name expect)
    cmake_parse_arguments(R "" "IN;OUT" "ARGS" ${ARGN})
    set(extra "")
    if(R_IN)
        list(APPEND extra INPUT_FILE "${R_IN}")
    endif()
    if(R_OUT)
        list(APPEND extra OUTPUT_FILE "${R_OUT}")
    else()
        list(APPEND extra OUTPUT_VARIABLE out)
    endif()
    execute_process(COMMAND "${DESCLI}" ${R_ARGS}
        RESULT_VARIABLE rc ERROR_VARIABLE err ${extra})
    count_check()
    if(NOT "${rc}" STREQUAL "${expect}")
        fail("${name}: exit code ${rc}, expected ${expect}\n  args: ${R_ARGS}\n  stderr: ${err}")
    endif()
    set(RUN_OUT "${out}" PARENT_SCOPE)
    set(RUN_ERR "${err}" PARENT_SCOPE)
endfunction()

function(expect_same_file name a b)
    count_check()
    execute_process(COMMAND "${CMAKE_COMMAND}" -E compare_files "${a}" "${b}" RESULT_VARIABLE rc)
    if(NOT rc EQUAL 0)
        fail("${name}: ${a} and ${b} differ")
    endif()
endfunction()

function(expect_equal name got want)
    count_check()
    if(NOT "${got}" STREQUAL "${want}")
        fail("${name}: got '${got}', want '${want}'")
    endif()
endfunction()

set(K8  "133457799BBCDFF1")
set(K16 "0123456789ABCDEF23456789ABCDEF01")
set(K24 "0123456789ABCDEF23456789ABCDEF01456789ABCDEF0123")
set(IV  "A0A1A2A3A4A5A6A7")
set(Q --quiet)

# ---------------------------------------------------------------------------
# Test inputs. Binary data is made by CTR-encrypting text, which gives
# arbitrary bytes (including 00 and FF) without needing a binary writer.
# ---------------------------------------------------------------------------
file(WRITE "${WORK}/empty.bin" "")
file(WRITE "${WORK}/one.txt" "x")
file(WRITE "${WORK}/eight.txt" "ABCDEFGH")
string(RANDOM LENGTH 64 chunk)
string(REPEAT "${chunk}" 16384 big)                      # 1 MiB
file(WRITE "${WORK}/big.txt" "${big}")
run("make binary" 0 IN "${WORK}/big.txt" OUT "${WORK}/big.bin"
    ARGS enc --alg des --mode ctr --key ${K8} --iv ${IV} ${Q})
file(SIZE "${WORK}/big.bin" big_size)
expect_equal("binary input size" "${big_size}" "1048576")

# ---------------------------------------------------------------------------
# 1. Round trips: every mode, des and 3des, several sizes, files and pipes.
# ---------------------------------------------------------------------------
foreach(mode ecb cbc cfb ofb ctr)
    foreach(alg_key "des;${K8}" "3des;${K24}" "3des;${K16}")
        list(GET alg_key 0 alg)
        list(GET alg_key 1 key)
        foreach(src empty.bin one.txt eight.txt big.bin)
            set(tag "${mode}-${alg}-${src}")
            run("enc ${tag}" 0 ARGS enc --alg ${alg} --mode ${mode} --key ${key} ${Q}
                --in "${WORK}/${src}" --out "${WORK}/${tag}.enc")
            run("dec ${tag}" 0 ARGS dec --alg ${alg} --mode ${mode} --key ${key} ${Q}
                --in "${WORK}/${tag}.enc" --out "${WORK}/${tag}.dec")
            expect_same_file("round trip ${tag}" "${WORK}/${src}" "${WORK}/${tag}.dec")
        endforeach()
    endforeach()
endforeach()

# stdin -> stdout (default --in/--out), with an explicit IV.
run("pipe enc" 0 IN "${WORK}/big.bin" OUT "${WORK}/pipe.enc"
    ARGS enc --key ${K24} --iv ${IV} ${Q})
run("pipe dec" 0 IN "${WORK}/pipe.enc" OUT "${WORK}/pipe.dec"
    ARGS dec --key ${K24} --iv ${IV} ${Q})
expect_same_file("pipe round trip" "${WORK}/big.bin" "${WORK}/pipe.dec")

# ---------------------------------------------------------------------------
# 2. Interop with OpenSSL-computed ciphertexts, through --hex.
# ---------------------------------------------------------------------------
# openssl enc -des-ecb -K 133457799BBCDFF1 -nopad  <<< "ABCDEFGH"
run("des-ecb hex" 0 IN "${WORK}/eight.txt"
    ARGS enc --alg des --mode ecb --pad none --key ${K8} --hex ${Q})
expect_equal("des-ecb vs openssl" "${RUN_OUT}" "0EE11BD2808EF0A1\n")

# openssl enc -des-ede3-cbc -K <K24> -iv A0A1A2A3A4A5A6A7  <<< "Hello, legacy world!"
set(HELLO_CT "A68C2119A270F224FABA01C060F1BAF5C7C8C6EEAE997ED3")
file(WRITE "${WORK}/hello.txt" "Hello, legacy world!")
run("3des-cbc hex" 0 IN "${WORK}/hello.txt" ARGS enc --key ${K24} --iv ${IV} --hex ${Q})
expect_equal("3des-cbc vs openssl" "${RUN_OUT}" "${HELLO_CT}\n")

# Decrypt hex input, with separators and lower case.
file(WRITE "${WORK}/hello.hex" "a68c2119 a270f224:faba01c0\n60f1baf5 c7c8c6ee ae997ed3\n")
run("3des-cbc dec hex" 0 IN "${WORK}/hello.hex" OUT "${WORK}/hello.dec"
    ARGS dec --key ${K24} --iv ${IV} --hex ${Q})
expect_same_file("3des-cbc dec vs openssl" "${WORK}/hello.txt" "${WORK}/hello.dec")

# Key with spaces/colons, and from a key file.
run("key separators" 0 IN "${WORK}/eight.txt"
    ARGS enc --alg des --mode ecb --pad none --key "13:34:57:79 9B:BC:DF:F1" --hex ${Q})
expect_equal("key separators" "${RUN_OUT}" "0EE11BD2808EF0A1\n")
file(WRITE "${WORK}/key.txt" "${K8}\n")
run("key file" 0 IN "${WORK}/eight.txt"
    ARGS enc --alg des --mode ecb --pad none --key-file "${WORK}/key.txt" --hex ${Q})
expect_equal("key file" "${RUN_OUT}" "0EE11BD2808EF0A1\n")

# ---------------------------------------------------------------------------
# 3. Random IV: written in front, different each run, read back on dec.
# ---------------------------------------------------------------------------
run("iv a" 0 IN "${WORK}/hello.txt" OUT "${WORK}/iv_a.enc" ARGS enc --key ${K24} ${Q})
run("iv b" 0 IN "${WORK}/hello.txt" OUT "${WORK}/iv_b.enc" ARGS enc --key ${K24} ${Q})
file(SIZE "${WORK}/iv_a.enc" iv_size)
expect_equal("IV || ciphertext size" "${iv_size}" "32")        # 8 + 24
file(READ "${WORK}/iv_a.enc" a HEX)
file(READ "${WORK}/iv_b.enc" b HEX)
count_check()
if(a STREQUAL b)
    fail("two encryptions with random IVs gave the same output")
endif()
run("iv dec" 0 IN "${WORK}/iv_a.enc" OUT "${WORK}/iv_a.dec" ARGS dec --key ${K24} ${Q})
expect_same_file("random IV round trip" "${WORK}/hello.txt" "${WORK}/iv_a.dec")
# With --iv given, nothing is put in front.
run("no prefix" 0 IN "${WORK}/hello.txt" OUT "${WORK}/np.enc" ARGS enc --key ${K24} --iv ${IV} ${Q})
file(SIZE "${WORK}/np.enc" np_size)
expect_equal("no IV prefix with --iv" "${np_size}" "24")

# ---------------------------------------------------------------------------
# 4. Exit codes.
# ---------------------------------------------------------------------------
run("help" 0 ARGS --help)
count_check()
if(NOT RUN_OUT MATCHES "SECURITY")
    fail("--help has no security notice")
endif()
run("version" 0 ARGS --version)

set(E "${WORK}/eight.txt")
run("no command"        1 ARGS --key ${K24} --in ${E})
run("unknown option"    1 ARGS enc --key ${K24} --bogus --in ${E})
run("no key"            1 ARGS enc --in ${E})
run("two keys"          1 ARGS enc --key ${K24} --key-file "${WORK}/key.txt" --in ${E})
run("bad hex key"       1 ARGS enc --key 12345G --in ${E})
run("odd hex key"       1 ARGS enc --key 123 --in ${E})
run("des key length"    1 ARGS enc --alg des --key ${K16} --in ${E})
run("3des key length"   1 ARGS enc --key 0123456789ABCDEF0123 --in ${E})
run("iv with ecb"       1 ARGS enc --mode ecb --key ${K24} --iv ${IV} --in ${E})
run("short iv"          1 ARGS enc --key ${K24} --iv A0A1 --in ${E})
run("pkcs7 with ctr"    1 ARGS enc --mode ctr --pad pkcs7 --key ${K24} --iv ${IV} --in ${E})
run("bad alg"           1 ARGS enc --alg aes --key ${K24} --in ${E})
run("missing value"     1 ARGS enc --key)
run("bad hex input"     1 IN "${WORK}/one.txt" ARGS dec --key ${K24} --iv ${IV} --hex)

run("missing input"     2 ARGS enc --key ${K24} --in "${WORK}/no-such-file")
run("missing key file"  2 ARGS enc --key-file "${WORK}/no-such-key" --in ${E})
run("bad output dir"    2 ARGS enc --key ${K24} --in ${E} --out "${WORK}/no-such-dir/x.enc")

run("wrong key"         3 ARGS dec --key ${K16} --iv ${IV} --in "${WORK}/np.enc" --out "${WORK}/wk.dec")
# The message must not say which check failed (padding-oracle hygiene).
count_check()
if(RUN_ERR MATCHES "[Pp]adding")
    fail("error message reveals a padding failure: ${RUN_ERR}")
endif()
string(SUBSTRING "${HELLO_CT}" 0 40 trunc)                # 20 bytes: not whole blocks
file(WRITE "${WORK}/trunc.hex" "${trunc}")
run("truncated"         3 ARGS dec --key ${K24} --iv ${IV} --hex --in "${WORK}/trunc.hex"
                                   --out "${WORK}/tr.dec")
run("unaligned no pad"  3 ARGS enc --mode ecb --pad none --key ${K24} --in "${WORK}/hello.txt"
                                   --out "${WORK}/un.enc")
run("short for IV"      3 ARGS dec --key ${K24} --in "${WORK}/one.txt" --out "${WORK}/s.dec")
run("strict weak key"   3 ARGS enc --alg des --key 0101010101010101 --strict --in ${E}
                                   --out "${WORK}/w.enc")
run("strict 1-key 3des" 3 ARGS enc --key ${K8} --strict --in ${E} --out "${WORK}/w.enc")

# ---------------------------------------------------------------------------
# 5. Failed runs leave nothing behind and do not touch an existing file.
# ---------------------------------------------------------------------------
foreach(f wk.dec tr.dec un.enc s.dec w.enc)
    count_check()
    if(EXISTS "${WORK}/${f}")
        fail("failed run left output file ${f}")
    endif()
endforeach()

file(WRITE "${WORK}/keep.txt" "keep me")
run("fail keeps old file" 3 ARGS dec --key ${K16} --iv ${IV} --in "${WORK}/np.enc"
    --out "${WORK}/keep.txt")
file(READ "${WORK}/keep.txt" kept)
expect_equal("existing output untouched" "${kept}" "keep me")

file(GLOB leftovers "${WORK}/*.tmp-*")
expect_equal("no temp files left" "${leftovers}" "")

# Same file for input and output works (temp file + rename).
file(COPY_FILE "${WORK}/hello.txt" "${WORK}/inplace.txt")
run("in-place enc" 0 ARGS enc --key ${K24} --iv ${IV} ${Q} --in "${WORK}/inplace.txt" --out "${WORK}/inplace.txt")
run("in-place dec" 0 ARGS dec --key ${K24} --iv ${IV} ${Q} --in "${WORK}/inplace.txt" --out "${WORK}/inplace.txt")
expect_same_file("in-place round trip" "${WORK}/hello.txt" "${WORK}/inplace.txt")

# ---------------------------------------------------------------------------
# 6. Warnings.
# ---------------------------------------------------------------------------
run("warning shown" 0 ARGS enc --key ${K24} --in ${E} --out "${WORK}/w1.enc")
count_check()
if(NOT RUN_ERR MATCHES "deprecated")
    fail("no deprecation warning without --quiet")
endif()
run("weak key warning" 0 ARGS enc --alg des --key 0101010101010101 --in ${E} --out "${WORK}/w2.enc")
count_check()
if(NOT RUN_ERR MATCHES "weak")
    fail("no weak-key warning")
endif()
run("quiet" 0 ARGS enc --alg des --key 0101010101010101 --quiet --in ${E} --out "${WORK}/w3.enc")
expect_equal("--quiet stderr" "${RUN_ERR}" "")

# ---------------------------------------------------------------------------
# 7. Trace (only in trace builds).
# ---------------------------------------------------------------------------
if(HAS_TRACE)
    file(WRITE "${WORK}/grabbe.hex" "0123456789ABCDEF")
    run("trace" 0 IN "${WORK}/grabbe.hex" OUT "${WORK}/grabbe.out"
        ARGS dec --alg des --mode ecb --key ${K8} --hex --trace ${Q})
    count_check()
    if(NOT RUN_ERR MATCHES "round 16")
        fail("--trace printed no rounds")
    endif()
else()
    run("trace unavailable" 1 ARGS enc --alg des --mode ecb --key ${K8} --trace)
endif()

# ---------------------------------------------------------------------------
get_property(failures GLOBAL PROPERTY CLI_FAILURES)
get_property(checks GLOBAL PROPERTY CLI_CHECKS)
message(STATUS "descli: ${checks} checks, ${failures} failures")
if(failures GREATER 0)
    message(FATAL_ERROR "descli tests failed")
endif()
