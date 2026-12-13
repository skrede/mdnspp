cmake_minimum_required(VERSION 3.25)
include("${CMAKE_CURRENT_LIST_DIR}/common.cmake")

mdnspp_check_root_argument()
mdnspp_check_files(files "${ROOT}")
mdnspp_check_filter(headers files "[.]h$")

string(ASCII 9 tab)
string(CONCAT directive "(^|[^A-Za-z0-9_])us" "ing[ ${tab}]+name" "space[ ${tab}]+[A-Za-z_:]")
mdnspp_check_rule("${ROOT}" headers "using-directive in a header" "${directive}")
mdnspp_check_finish(using_namespace)
