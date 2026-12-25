---
paths:
  - "**/*.{cpp,cc,cxx,hpp,hh,hxx,ipp,tpp}"
---

## Applicable guidance

- The C++ wrapper is header-only C++11 (`include/pubnub/cpp/`, targets `pubnub::cpp` and
  `pubnub::cpp_nlohmann`, tests `tests/cpp/`) over the public C API; keep the C core independently
  usable. Use `change-cpp-wrapper` and load only the affected sections of the wrapper guide.
- Children are destroyed before their `Client` (owner: docs/engineering/cpp-wrapper.md § Decisions).
  `Result<T>` reports errors as results; `value()` throws only when `PUBNUB_CPP_EXCEPTIONS` is ON
  and exceptions are enabled.
- Do not unwind exceptions through C frames or claim `noexcept` without a non-throwing path
  (`bugprone-exception-escape` is an open maintainer decision; owner:
  docs/engineering/cpp-wrapper.md § Open maintainer decision: `bugprone-exception-escape`).
- A public C header change needs the matching wrapper and manifest change in the same change
  (`cpp-drift`; owner: docs/engineering/cpp-wrapper.md § Sync rule). Wrapper-ON rejects
  `PUBNUB_CFG_NO_HEAP=1` and the `arena` allocator (owner: docs/engineering/cpp-wrapper.md §
  Decisions).
- `cpp*` names are available lanes, not a command to run every lane after each edit or commit.
  C-only checks do not cover C++, and their comment-only exemption never applies to C++.

Before changing wrapper code: MUST read docs/engineering/cpp-wrapper.md § Load only the affected
contract.
