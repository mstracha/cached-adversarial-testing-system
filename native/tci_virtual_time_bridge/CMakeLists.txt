cmake_minimum_required(VERSION 3.25)

project(ats_tci_virtual_time_bridge LANGUAGES CXX)

# Exactly one reviewed target identity is compiled into the bridge. TARGET_PROFILE has no
# default: an unselected configure fails, and an identity outside the closed allowlist below
# fails the same way, so the v1.0.0 pin cannot be weakened by an ambient source directory.
set(TARGET_PROFILE "" CACHE STRING "Reviewed target profile: tci-virtual-time-v1.0.0 or tci-virtual-time-v1.0.1-candidate")
set(TCI_SOURCE_DIR "" CACHE PATH "Absolute path to the pinned TCI checkout")
set(TCI_SOURCE_COMMIT "" CACHE STRING "Verified TCI checkout commit")

if(TARGET_PROFILE STREQUAL "tci-virtual-time-v1.0.0")
  set(_TCI_PIN "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87")
elseif(TARGET_PROFILE STREQUAL "tci-virtual-time-v1.0.1-candidate")
  # Locally corrected inclusive-minimum candidate checkout, never a published release.
  set(_TCI_PIN "f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1")
else()
  message(FATAL_ERROR
    "TARGET_PROFILE must name one reviewed target identity: "
    "tci-virtual-time-v1.0.0 or tci-virtual-time-v1.0.1-candidate")
endif()

if(NOT IS_ABSOLUTE "${TCI_SOURCE_DIR}")
  message(FATAL_ERROR "TCI_SOURCE_DIR must be an explicit absolute pinned checkout")
endif()
if(NOT TCI_SOURCE_COMMIT STREQUAL _TCI_PIN)
  message(FATAL_ERROR "TCI_SOURCE_COMMIT does not match the reviewed commit for ${TARGET_PROFILE}")
endif()
if(NOT EXISTS "${TCI_SOURCE_DIR}/CMakeLists.txt")
  message(FATAL_ERROR "TCI_SOURCE_DIR is not a complete checkout")
endif()

set(BUILD_TESTING OFF CACHE BOOL "" FORCE)

# The static runtime policy is a global default and must be established before the pinned
# TCI subdirectory is added, so the pinned static library and the bridge are compiled against
# the same runtime. A target property set after add_subdirectory only reaches the bridge and
# would let the two halves of one link mix static and DLL runtimes.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_subdirectory("${TCI_SOURCE_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/tci" EXCLUDE_FROM_ALL)

if(NOT TARGET teleoperation_command_interpolator)
  message(FATAL_ERROR "Pinned TCI target teleoperation_command_interpolator is missing")
endif()

add_executable(ats_tci_virtual_time_bridge main.cpp)
target_compile_features(ats_tci_virtual_time_bridge PRIVATE cxx_std_17)
set_target_properties(
  ats_tci_virtual_time_bridge
  PROPERTIES
    CXX_EXTENSIONS OFF
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>"
)
target_link_libraries(ats_tci_virtual_time_bridge PRIVATE teleoperation_command_interpolator)
target_compile_definitions(
  ats_tci_virtual_time_bridge
  PRIVATE
    ATS_TCI_PROFILE_ID="${TARGET_PROFILE}"
    ATS_TCI_SOURCE_COMMIT="${TCI_SOURCE_COMMIT}"
)

if(MSVC)
  target_compile_options(ats_tci_virtual_time_bridge PRIVATE /W4 /permissive-)
endif()
