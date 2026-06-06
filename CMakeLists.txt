cmake_minimum_required(VERSION 3.14)

# Хак для совместимости старой версии doctest с новыми версиями CMake на Mac
set(CMAKE_POLICY_VERSION_MINIMUM 3.5 CACHE STRING "Workaround for doctest")

project(SiemSimulator CXX)

set(CMAKE_CXX_STANDARD 17)

set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Ядро системы
add_library(siem_core src/siem.cpp src/siem.hpp)

# Основная программа
add_executable(siem_sim src/main.cpp)
target_link_libraries(siem_sim PRIVATE siem_core)

# Настройка тестов (Doctest скачивается автоматически)
enable_testing()
include(FetchContent)
FetchContent_Declare(
    doctest
    GIT_REPOSITORY https://github.com/doctest/doctest.git
    GIT_TAG v2.4.11
)
FetchContent_MakeAvailable(doctest)

# Исполняемый файл для тестов
add_executable(siem_tests tests/test_main.cpp)
target_link_libraries(siem_tests PRIVATE siem_core doctest::doctest)

# Регистрация тестов для команды ctest
add_test(NAME AllTests COMMAND siem_tests)
