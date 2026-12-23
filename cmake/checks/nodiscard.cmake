cmake_minimum_required(VERSION 3.25)
include("${CMAKE_CURRENT_LIST_DIR}/common.cmake")

mdnspp_check_root_argument()
mdnspp_check_files(files "${ROOT}")
mdnspp_check_filter(sources files "^(lib|tests|examples)/.*[.](h|hpp|cpp|cc)$")

string(CONCAT attribute "\\[\\[[^]]*no" "discard")
mdnspp_check_rule("${ROOT}" sources "nodiscard attribute" "${attribute}")
mdnspp_check_finish(nodiscard)
