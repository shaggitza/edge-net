#pragma once

// A vector for the mesh's own element types. std::vector instantiates its
// growth path (_M_realloc_insert, ~200 B on a BK7231T) once per element type
// and insert flavour; here growth is one shared non-template function that
// copies trivially copyable elements with memcpy and moves the others through a
// small per-type relocation. Iterators are plain pointers, so the standard
// algorithms work unchanged; like std::vector, growth invalidates them.

#include <algorithm>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <iterator>
#include <memory>
#include <new>
#include <type_traits>
#include <utility>

namespace esphome::edge_net {

class VecBase {
 protected:
  // Moves `count` elements from `from` into raw memory at `to` and destroys the originals.
  using Relocate = void (*)(void *to, void *from, size_t count);
  VecBase() = default;
  VecBase(const VecBase &) = delete;
  VecBase &operator=(const VecBase &) = delete;
  ~VecBase() { std::free(data_); }

  // Room for at least `need` elements; nullptr `relocate` means memcpy. Doubles
  // from one element, as std::vector does: most of the mesh's lists hold one
  // or two entries, and a larger first block is heap a tight ESP32 lacks.
  __attribute__((noinline)) void grow(size_t need, size_t element, Relocate relocate) {
    size_t capacity = capacity_ ? capacity_ * 2 : 1;
    if (capacity < need) capacity = need;
    void *grown = std::malloc(capacity * element);
    if (!grown) std::abort();  // As std::vector's allocation failure without exceptions.
    if (size_) {
      if (relocate) relocate(grown, data_, size_);
      else std::memcpy(grown, data_, size_ * element);
    }
    std::free(data_);
    data_ = grown;
    capacity_ = capacity;
  }
  void swap_base(VecBase &other) {
    std::swap(data_, other.data_);
    std::swap(size_, other.size_);
    std::swap(capacity_, other.capacity_);
  }

  void *data_{nullptr};
  size_t size_{0}, capacity_{0};
};

template<class T> class Vec : private VecBase {
 public:
  using value_type = T;
  using size_type = size_t;
  using difference_type = std::ptrdiff_t;
  using reference = T &;
  using const_reference = const T &;
  using pointer = T *;
  using const_pointer = const T *;
  using iterator = T *;
  using const_iterator = const T *;

  Vec() = default;
  Vec(std::initializer_list<T> values) { append(values.begin(), values.end()); }
  explicit Vec(size_t count) { resize(count); }
  Vec(size_t count, const T &value) { resize(count, value); }
  template<class It, class = typename std::iterator_traits<It>::iterator_category> Vec(It first, It last) {
    append(first, last);
  }
  Vec(const Vec &other) { append(other.begin(), other.end()); }
  Vec(Vec &&other) noexcept { swap_base(other); }
  Vec &operator=(const Vec &other) {
    if (this != &other) { clear(); append(other.begin(), other.end()); }
    return *this;
  }
  Vec &operator=(Vec &&other) noexcept {
    if (this != &other) { clear(); swap_base(other); }
    return *this;
  }
  Vec &operator=(std::initializer_list<T> values) {
    clear();
    append(values.begin(), values.end());
    return *this;
  }
  ~Vec() { clear(); }

  T *data() { return static_cast<T *>(data_); }
  const T *data() const { return static_cast<const T *>(data_); }
  size_t size() const { return size_; }
  size_t capacity() const { return capacity_; }
  bool empty() const { return !size_; }
  iterator begin() { return data(); }
  iterator end() { return data() + size_; }
  const_iterator begin() const { return data(); }
  const_iterator end() const { return data() + size_; }
  const_iterator cbegin() const { return begin(); }
  const_iterator cend() const { return end(); }
  T &operator[](size_t i) { return data()[i]; }
  const T &operator[](size_t i) const { return data()[i]; }
  T &front() { return data()[0]; }
  const T &front() const { return data()[0]; }
  T &back() { return data()[size_ - 1]; }
  const T &back() const { return data()[size_ - 1]; }

  void reserve(size_t count) {
    if (count > capacity_) grow(count, sizeof(T), relocator());
  }
  template<class... Args> T &emplace_back(Args &&...args) {
    if (size_ == capacity_) {
      T value(std::forward<Args>(args)...);  // The arguments may live in this vector.
      grow(size_ + 1, sizeof(T), relocator());
      new (end()) T(std::move(value));
    } else {
      new (end()) T(std::forward<Args>(args)...);
    }
    ++size_;
    return back();
  }
  void push_back(const T &value) { emplace_back(value); }
  void push_back(T &&value) { emplace_back(std::move(value)); }
  void pop_back() { data()[--size_].~T(); }
  void clear() {
    std::destroy(begin(), end());
    size_ = 0;
  }
  void resize(size_t count) {
    reserve(count);
    while (size_ < count) { new (end()) T(); ++size_; }
    while (size_ > count) pop_back();
  }
  void resize(size_t count, const T &value) {
    reserve(count);
    while (size_ < count) { new (end()) T(value); ++size_; }
    while (size_ > count) pop_back();
  }

  iterator erase(const_iterator position) { return erase(position, position + 1); }
  iterator erase(const_iterator first, const_iterator last) {
    auto *at = begin() + (first - cbegin());
    auto *tail = std::move(begin() + (last - cbegin()), end(), at);
    std::destroy(tail, end());
    size_ = tail - begin();
    return at;
  }
  iterator insert(const_iterator position, const T &value) { return emplace(position, value); }
  iterator insert(const_iterator position, T &&value) { return emplace(position, std::move(value)); }
  template<class It, class = typename std::iterator_traits<It>::iterator_category>
  iterator insert(const_iterator position, It first, It last) {
    size_t at = position - cbegin(), old = size_;
    append(first, last);
    std::rotate(begin() + at, begin() + old, end());
    return begin() + at;
  }
  template<class... Args> iterator emplace(const_iterator position, Args &&...args) {
    size_t at = position - cbegin();
    emplace_back(std::forward<Args>(args)...);
    std::rotate(begin() + at, end() - 1, end());
    return begin() + at;
  }
  template<class It> void assign(It first, It last) {
    clear();
    append(first, last);
  }
  void swap(Vec &other) { swap_base(other); }

  friend bool operator==(const Vec &a, const Vec &b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
  }
  friend bool operator!=(const Vec &a, const Vec &b) { return !(a == b); }
  friend bool operator<(const Vec &a, const Vec &b) {
    return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
  }

 private:
  static void relocate(void *to, void *from, size_t count) {
    auto *source = static_cast<T *>(from), *target = static_cast<T *>(to);
    for (size_t i = 0; i < count; ++i) {
      new (target + i) T(std::move(source[i]));
      source[i].~T();
    }
  }
  static constexpr Relocate relocator() { return std::is_trivially_copyable_v<T> ? nullptr : &relocate; }
  template<class It> void append(It first, It last) {
    if constexpr (std::is_base_of_v<std::forward_iterator_tag, typename std::iterator_traits<It>::iterator_category>)
      reserve(size_ + size_t(std::distance(first, last)));
    for (; first != last; ++first) emplace_back(*first);
  }
};

}  // namespace esphome::edge_net
