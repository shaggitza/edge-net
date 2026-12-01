#pragma once

// An ordered map (and set) for the mesh's small tables. Each entry is a heap node, as in
// std::map, so references to values stay valid; the order is a sorted array of
// node pointers whose search, insert and erase are one shared implementation
// instead of a red-black tree instantiated per value type (several KB of
// flash on a BK7231T). Iterators are positions: an insert or erase in the same
// map invalidates them, except the iterator erase() returns. Host tests check
// that (EDGE_NATIVE_HOST_TEST).

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <new>
#include <tuple>
#include <type_traits>
#include <utility>

#ifdef EDGE_NATIVE_HOST_TEST
#include <cassert>
#define EDGE_MAP_CHECK(condition) assert(condition)
#else
#define EDGE_MAP_CHECK(condition) ((void) 0)
#endif

namespace esphome::edge_net {

class MapBase {
 protected:
  // Three-way comparison of the keys at the start of two nodes (or a node and a key).
  using Compare = int (*)(const void *, const void *);
  MapBase() = default;
  MapBase(const MapBase &) = delete;
  MapBase &operator=(const MapBase &) = delete;
  ~MapBase() { std::free(nodes_); }

  // The first position whose key is not less than `key`.
  __attribute__((noinline)) size_t lower(const void *key, Compare compare) const {
    size_t low = 0, high = size_;
    while (low < high) {
      size_t mid = (low + high) / 2;
      if (compare(nodes_[mid], key) < 0) low = mid + 1; else high = mid;
    }
    return low;
  }
  // Position of `key`, or size_.
  __attribute__((noinline)) size_t locate(const void *key, Compare compare) const {
    size_t at = lower(key, compare);
    return at < size_ && compare(nodes_[at], key) == 0 ? at : size_;
  }
  __attribute__((noinline)) void insert_at(size_t at, void *node) {
    if (size_ == capacity_) {
      size_t capacity = capacity_ ? capacity_ * 2 : 4;
      auto *grown = static_cast<void **>(std::realloc(nodes_, capacity * sizeof(void *)));
      if (!grown) std::abort();  // As std::map's allocation failure without exceptions.
      nodes_ = grown;
      capacity_ = capacity;
    }
    std::memmove(nodes_ + at + 1, nodes_ + at, (size_ - at) * sizeof(void *));
    nodes_[at] = node;
    ++size_;
    ++version_;
  }
  __attribute__((noinline)) void *remove_at(size_t at) {
    void *node = nodes_[at];
    std::memmove(nodes_ + at, nodes_ + at + 1, (size_ - at - 1) * sizeof(void *));
    --size_;
    ++version_;
    return node;
  }

  void **nodes_{nullptr};
  size_t size_{0}, capacity_{0};
  uint32_t version_{0};  // Bumped on every insert and erase; host tests check iterators against it.
};

template<class K, class V> class Map : private MapBase {
 public:
  using key_type = K;
  using mapped_type = V;
  using value_type = std::pair<const K, V>;
  using size_type = size_t;

  template<bool Const> class Iterator {
    using Owner = std::conditional_t<Const, const Map, Map>;

   public:
    using iterator_category = std::bidirectional_iterator_tag;
    using value_type = Map::value_type;
    using difference_type = std::ptrdiff_t;
    using pointer = std::conditional_t<Const, const value_type *, value_type *>;
    using reference = std::conditional_t<Const, const value_type &, value_type &>;

    Iterator() = default;
    Iterator(Owner *map, size_t at) : map_(map), at_(at) {
#ifdef EDGE_NATIVE_HOST_TEST
      version_ = map->version_;
#endif
    }
    template<bool C = Const, class = std::enable_if_t<C>> Iterator(const Iterator<false> &other)
        : map_(other.map_), at_(other.at_) {
#ifdef EDGE_NATIVE_HOST_TEST
      version_ = other.version_;
#endif
    }
    reference operator*() const { check(); return *static_cast<pointer>(map_->nodes_[at_]); }
    pointer operator->() const { return &**this; }
    Iterator &operator++() { check(); ++at_; return *this; }
    Iterator operator++(int) { auto old = *this; ++*this; return old; }
    Iterator &operator--() { check(); --at_; return *this; }
    Iterator operator--(int) { auto old = *this; --*this; return old; }
    bool operator==(const Iterator &other) const { check(); return at_ == other.at_; }
    bool operator!=(const Iterator &other) const { return !(*this == other); }

   private:
    template<class, class> friend class Map;
    template<bool> friend class Iterator;
    void check() const { EDGE_MAP_CHECK(map_ && version_ == map_->version_); }
    Owner *map_{nullptr};
    size_t at_{0};
#ifdef EDGE_NATIVE_HOST_TEST
    uint32_t version_{0};
#endif
  };
  using iterator = Iterator<false>;
  using const_iterator = Iterator<true>;

  Map() = default;
  Map(const Map &other) { *this = other; }
  Map(Map &&other) noexcept { swap(other); }
  Map &operator=(const Map &other) {
    if (this == &other) return *this;
    clear();
    for (auto &entry : other) append(new value_type(entry));
    return *this;
  }
  Map &operator=(Map &&other) noexcept {
    if (this != &other) { clear(); swap(other); }
    return *this;
  }
  ~Map() { clear(); }

  size_t size() const { return size_; }
  bool empty() const { return !size_; }
  iterator begin() { return {this, 0}; }
  iterator end() { return {this, size_}; }
  const_iterator begin() const { return {this, 0}; }
  const_iterator end() const { return {this, size_}; }

  iterator find(const K &key) { return {this, locate(&key, compare)}; }
  const_iterator find(const K &key) const { return {this, locate(&key, compare)}; }
  size_t count(const K &key) const { return locate(&key, compare) < size_; }
  V &at(const K &key) {
    size_t at = locate(&key, compare);
    EDGE_MAP_CHECK(at < size_);
    return node(at)->second;
  }
  const V &at(const K &key) const {
    size_t at = locate(&key, compare);
    EDGE_MAP_CHECK(at < size_);
    return node(at)->second;
  }
  V &operator[](const K &key) { return try_emplace(key).first->second; }

  template<class... Args> std::pair<iterator, bool> try_emplace(const K &key, Args &&...args) {
    size_t at = lower(&key, compare);
    if (at < size_ && compare(nodes_[at], &key) == 0) return {iterator(this, at), false};
    insert_at(at, new value_type(std::piecewise_construct, std::forward_as_tuple(key),
                                 std::forward_as_tuple(std::forward<Args>(args)...)));
    return {iterator(this, at), true};
  }
  template<class Value> std::pair<iterator, bool> emplace(const K &key, Value &&value) {
    return try_emplace(key, std::forward<Value>(value));
  }

  iterator erase(const_iterator position) {
    position.check();
    delete static_cast<value_type *>(remove_at(position.at_));
    return {this, position.at_};
  }
  size_t erase(const K &key) {
    size_t at = locate(&key, compare);
    if (at == size_) return 0;
    delete static_cast<value_type *>(remove_at(at));
    return 1;
  }
  void clear() {
    for (size_t i = 0; i < size_; ++i) delete node(i);
    size_ = 0;
    ++version_;
  }

 private:
  static int compare(const void *a, const void *b) {
    auto &x = *static_cast<const K *>(a), &y = *static_cast<const K *>(b);
    return x < y ? -1 : y < x ? 1 : 0;
  }
  value_type *node(size_t at) const { return static_cast<value_type *>(nodes_[at]); }
  void append(value_type *entry) { insert_at(size_, entry); }  // `other` is already sorted.
  void swap(Map &other) {
    std::swap(nodes_, other.nodes_);
    std::swap(size_, other.size_);
    std::swap(capacity_, other.capacity_);
    ++version_;
    ++other.version_;
  }
};

// The ordered set of the same shape (heap keys, sorted pointer array).
template<class K> class Set : private MapBase {
 public:
  class const_iterator {
   public:
    using iterator_category = std::bidirectional_iterator_tag;
    using value_type = K;
    using difference_type = std::ptrdiff_t;
    using pointer = const K *;
    using reference = const K &;

    const_iterator() = default;
    const_iterator(const Set *set, size_t at) : set_(set), at_(at) {
#ifdef EDGE_NATIVE_HOST_TEST
      version_ = set->version_;
#endif
    }
    reference operator*() const { check(); return *static_cast<const K *>(set_->nodes_[at_]); }
    pointer operator->() const { return &**this; }
    const_iterator &operator++() { check(); ++at_; return *this; }
    const_iterator operator++(int) { auto old = *this; ++*this; return old; }
    const_iterator &operator--() { check(); --at_; return *this; }
    const_iterator operator--(int) { auto old = *this; --*this; return old; }
    bool operator==(const const_iterator &other) const { check(); return at_ == other.at_; }
    bool operator!=(const const_iterator &other) const { return !(*this == other); }

   private:
    template<class> friend class Set;
    void check() const { EDGE_MAP_CHECK(set_ && version_ == set_->version_); }
    const Set *set_{nullptr};
    size_t at_{0};
#ifdef EDGE_NATIVE_HOST_TEST
    uint32_t version_{0};
#endif
  };
  using iterator = const_iterator;

  Set() = default;
  Set(const Set &other) { *this = other; }
  Set &operator=(const Set &other) {
    if (this == &other) return *this;
    clear();
    for (auto &key : other) insert_at(size_, new K(key));
    return *this;
  }
  ~Set() { clear(); }

  size_t size() const { return size_; }
  bool empty() const { return !size_; }
  const_iterator begin() const { return {this, 0}; }
  const_iterator end() const { return {this, size_}; }
  const_iterator find(const K &key) const { return {this, locate(&key, compare)}; }
  size_t count(const K &key) const { return locate(&key, compare) < size_; }

  bool insert(const K &key) {
    size_t at = lower(&key, compare);
    if (at < size_ && compare(nodes_[at], &key) == 0) return false;
    insert_at(at, new K(key));
    return true;
  }
  const_iterator erase(const_iterator position) {
    position.check();
    delete static_cast<K *>(remove_at(position.at_));
    return {this, position.at_};
  }
  size_t erase(const K &key) {
    size_t at = locate(&key, compare);
    if (at == size_) return 0;
    delete static_cast<K *>(remove_at(at));
    return 1;
  }
  void clear() {
    for (size_t i = 0; i < size_; ++i) delete static_cast<K *>(nodes_[i]);
    size_ = 0;
    ++version_;
  }

 private:
  static int compare(const void *a, const void *b) {
    auto &x = *static_cast<const K *>(a), &y = *static_cast<const K *>(b);
    return x < y ? -1 : y < x ? 1 : 0;
  }
};

}  // namespace esphome::edge_net
