#pragma once
/* This file is part of TurboJam project:
 * https://github.com/r2rationality/turbojam/ Copyright (c) 2025-2026 R2
 * Rationality OÜ (info at r2rationality dot com) This code is distributed under
 * the license specified in:
 * https://github.com/r2rationality/turbojam/blob/main/LICENSE */

#include "turbo/common/mutex.hpp"

#include "types/header.hpp"
#include "types/state-dict.hpp"
#include "types/tracked-cow-value.hpp"
#include <limits>
#include <memory>
#include <optional>
#include <turbo/storage/memory.hpp>
#include <turbo/storage/update.hpp>
#include <vector>

namespace turbo::jam {
    template<typename T>
    struct staged_value_t {
        using element_type = T;
        using ptr_type = std::shared_ptr<element_type>;

        staged_value_t(const staged_value_t &) = delete;
        staged_value_t(staged_value_t &&) = delete;
        staged_value_t & operator=(const staged_value_t &) = delete;
        staged_value_t & operator=(staged_value_t &&) = delete;

        staged_value_t(storage::db_ptr_t db, const state_key_t &key):
            _db{std::move(db)},
            _key{key}
        {
            if (!_db) [[unlikely]]
                throw error("a staged value requires an initialized state_dict!");
        }

        staged_value_t(storage::db_ptr_t db, const uint8_t code):
            staged_value_t{std::move(db), state_dict_t::make_key(code)}
        {
        }

        [[nodiscard]] const ptr_type &unmodified_ptr() const {
            if (_update_active) [[unlikely]]
                throw error("the unmodified value is unavailable after the value has been updated");
            return _storage();
        }

        [[nodiscard]] const element_type &unmodified() const {
            if (_update_active) [[unlikely]]
                throw error("the unmodified value is unavailable after the value has been updated");
            return *_storage();
        }

        void set(ptr_type &&new_ptr) {
            if (!new_ptr) [[unlikely]]
                throw error("cannot set a staged value to nullptr");
            if (_update_active) [[unlikely]]
                throw error("a staged value can be updated only once per transaction");
            if (new_ptr.use_count() != 1) [[unlikely]]
                throw error("a staged value requires exclusive ownership");
            _update_active = true;
            _ptr = std::move(new_ptr);
        }

        [[nodiscard]] element_type &update() {
            if (_update_active) [[unlikely]]
                throw error("a staged value can be updated only once per transaction");
            const auto &ptr = _storage();
            if (ptr.use_count() > 1)
                _ptr = std::make_shared<element_type>(*ptr);
            _update_active = true;
            return *ptr;
        }

        void stage() {
            if (_update_active)
                _db->set(_key, _encode(*_ptr));
        }

        void accept() noexcept {
            _update_active = false;
        }

        void reset() noexcept {
            _ptr.reset();
            _update_active = false;
        }
    private:
        storage::db_ptr_t _db;
        state_key_t _key;
        mutable ptr_type _ptr{};
        bool _update_active = false;

        static uint8_vector _encode(const element_type &v)
        {
            encoder enc{v};
            return {std::move(enc.bytes())};
        }

        const ptr_type &_storage() const {
            if (!_ptr) {
                const auto bytes = _db->get(_key);
                if (!bytes) [[unlikely]]
                    throw error{"a required state element is missing: {}", _key};
                _ptr = std::make_shared<element_type>(jam::from_bytes<element_type>(*bytes));
            }
            return _ptr;
        }
    };

    template<typename CFG>
    struct service_info_t {
        opaque_hash_t code_hash{}; // c (9.3)
        balance_t balance = 0; // b (9.3)
        // Gas is stored in its fixed-width representation.
        gas_t min_item_gas = 0; // g (9.3)
        gas_t min_memo_gas = 0; // m (9.3)
        uint64_t bytes = 0; // o (9.8)
        uint64_t deposit_offset = 0; // f (9.3)
        uint32_t items = 0; // i (9.8)
        time_slot_t<CFG> creation_slot = 0; // r (9.3)
        time_slot_t<CFG> last_accumulation_slot = 0; // a (9.3)
        service_id_t parent_service = 0; // p (9.3)

        void serialize(auto &archive)
        {
            using namespace std::string_view_literals;
            {
                uint8_t version = 0;
                archive.process("version"sv, version);
                if (version != 0) [[unlikely]]
                    throw error{"unsupported service_info_t version: {}", version};
            }
            archive.process("code_hash"sv, code_hash);
            archive.process("balance"sv, balance);
            archive.process("min_item_gas"sv, min_item_gas);
            archive.process("min_memo_gas"sv, min_memo_gas);
            archive.process("bytes"sv, bytes);
            archive.process("deposit_offset"sv, deposit_offset);
            archive.process("items"sv, items);
            archive.process("creation_slot"sv, creation_slot);
            archive.process("last_accumulation_slot"sv, last_accumulation_slot);
            archive.process("parent_service"sv, parent_service);
        }

        [[nodiscard]] bool add_items(const uint32_t new_items) {
            if (new_items + items < items) [[unlikely]]
                return false;
            items += new_items;
            return balance_ok();
        }

        [[nodiscard]] bool del_items(const uint32_t num_items) {
            if (items < num_items)
                return false;
            items -= num_items;
            return balance_ok();
        }

        [[nodiscard]] bool add_bytes(const uint64_t new_bytes) {
            if (new_bytes + bytes < bytes) [[unlikely]]
                return false;
            bytes += new_bytes;
            return balance_ok();
        }

        [[nodiscard]] bool del_bytes(const balance_t num_bytes) {
            if (bytes < num_bytes) [[unlikely]]
                return false;
            bytes -= num_bytes;
            return balance_ok();
        }

        [[nodiscard]] bool balance_ok() const {
            auto free = balance;
            if (free < std::numeric_limits<decltype(free)>::max() - deposit_offset) [[likely]]
                free += deposit_offset;
            else
                free = std::numeric_limits<decltype(free)>::max();
            if (free < CFG::BS_min_balance_per_service) [[unlikely]]
                return false;
            free -= CFG::BS_min_balance_per_service;
            if (free / CFG::BL_min_balance_per_octet < bytes) [[unlikely]]
                return false;
            free -= bytes * CFG::BL_min_balance_per_octet;
            return free / CFG::BI_min_balance_per_item >= items;
        }

        [[nodiscard]] balance_t threshold() const {
            static_assert(std::numeric_limits<decltype(balance)>::max() / CFG::BI_min_balance_per_item >= std::numeric_limits<decltype(items)>::max());
            static_assert(std::numeric_limits<decltype(balance)>::max() / CFG::BL_min_balance_per_octet >= std::numeric_limits<decltype(bytes)>::max());
            auto t = numeric_cast<decltype(balance)>(CFG::BS_min_balance_per_service);
            const auto items_cost = numeric_cast<decltype(balance)>(CFG::BI_min_balance_per_item) * items;
            if (t + items_cost < t) [[unlikely]]
                return std::numeric_limits<decltype(balance)>::max();
            t += items_cost;
            const auto bytes_cost = numeric_cast<decltype(balance)>(CFG::BL_min_balance_per_octet) * bytes;
            if (t + bytes_cost < t) [[unlikely]]
                return std::numeric_limits<decltype(balance)>::max();
            t += bytes_cost;
            return t >= deposit_offset ? t - deposit_offset : 0;
        }

        bool operator==(const service_info_t<CFG> &o) const noexcept = default;
    };

    struct lookup_meta_map_key_t {
        opaque_hash_t hash;
        uint32_t length;

        static uint32_t len_from_state_key(const state_key_t &k)
        {
            return jam::from_bytes<uint32_t>(byte_array<4>{k[1], k[3], k[5], k[7]});
        }

        void serialize(auto &archive)
        {
            using namespace std::placeholders;
            archive.process("hash", hash);
            archive.process("length", length);
        }

        std::strong_ordering operator<=>(const lookup_meta_map_key_t &o) const noexcept
        {
            const auto cmp = hash <=> o.hash;
            if (cmp != std::strong_ordering::equal)
                return cmp;
            return length <=> o.length;
        }

        bool operator==(const lookup_meta_map_key_t &o) const
        {
            return (*this <=> o) == std::strong_ordering::equal;
        }
    };

    template<typename CFG>
    using lookup_meta_map_val_t = sequence_t<time_slot_t<CFG>, 0, 3>;

    struct accounts_config_t {
        std::string key_name = "id";
        std::string val_name = "data";
    };

    template<typename CFG>
    struct account_updates_t;

    template<typename CFG>
    struct accounts_t {
        struct set_res_t {
            std::optional<size_t> prev_size{};
            bool ok = false;
        };

        accounts_t(const accounts_t &o)
        {
            *this = o;
        }

        accounts_t(accounts_t &&o) noexcept:
            _db{std::move(o._db)}
        {
        }

        accounts_t(storage::db_ptr_t db) noexcept:
            _db{std::move(db)}
        {
        }

        // Apply pending writes to this explicit destination and clear them from the source.
        void consume_from(account_updates_t<CFG> &&o);

        std::optional<service_info_t<CFG>> info_get(const service_id_t id) const
        {
            return _get_coded<service_info_t<CFG>>(_info_key(id));
        }

        [[nodiscard]] bool contains(const service_id_t id) const
        {
            return _db->get(_info_key(id)).has_value();
        }

        service_info_t<CFG> info_get_or_throw(const service_id_t id) const
        {
            auto info = info_get(id);
            if (info) [[likely]]
                return *info;
            throw err_bad_service_id_t{};
        }

        void info_erase(const service_id_t id)
        {
            _erase(_info_key(id));
        }

        void info_set(const service_id_t id, service_info_t<CFG> info)
        {
            _set_coded(_info_key(id), std::move(info));
        }

        std::optional<buffer> historical_lookup(const service_id_t id, const time_slot_t<CFG> &t, const opaque_hash_t &c) const {
            if (auto code = preimage_get(id, c); code && code->size() <= std::numeric_limits<decltype(lookup_meta_map_key_t::length)>::max()) {
                if (const auto l = lookup_get(id, lookup_meta_map_key_t{c, static_cast<decltype(lookup_meta_map_key_t::length)>(code->size())}); l) {
                    switch (l->size()) {
                        case 1U: {
                            if ((*l)[0] <= t)
                                return code;
                            break;
                        }
                        case 2U: {
                            if (static_cast<int>((*l)[0] <= t) & static_cast<int>(t < (*l)[1]))
                                return code;
                            break;
                        }
                        case 3U: {
                            if ((static_cast<int>((*l)[0] <= t) & static_cast<int>(t < (*l)[1])) | static_cast<int>((*l)[2] <= t))
                                return code;
                            break;
                        }
                    }
                }
            }
            return {};
        }

        std::optional<lookup_meta_map_val_t<CFG>> lookup_get(const service_id_t id, const lookup_meta_map_key_t &k) const
        {
            return _get_coded<lookup_meta_map_val_t<CFG>>(_lookup_key(id, k));
        }

        void lookup_erase(const service_id_t id, const lookup_meta_map_key_t &k)
        {
            _erase(_lookup_key(id, k));
        }

        void lookup_set(const service_id_t id, const lookup_meta_map_key_t &k, lookup_meta_map_val_t<CFG> val)
        {
            _set_coded(_lookup_key(id, k), std::move(val));
        }

        std::optional<buffer> preimage_get(const service_id_t id, const opaque_hash_t &k) const
        {
            return _db->get(_preimage_key(id, k));
        }

        void preimage_erase(const service_id_t id, const opaque_hash_t &k)
        {
            _erase(_preimage_key(id, k));
        }

        void preimage_set(const service_id_t id, const opaque_hash_t &k, const buffer &val)
        {
            _db->set(_preimage_key(id, k), val);
        }

        std::optional<buffer> storage_get(const service_id_t id, const buffer &k) const
        {
            const auto key = _storage_key(id, k);
            return _db->get(key);
        }

        void storage_set_raw(const service_id_t id, const buffer &k, const buffer &val)
        {
            const auto key = _storage_key(id, k);
            _db->set(key, val);
        }

        set_res_t storage_set(const service_id_t id, const buffer &k, const buffer &val)
        {
            const auto key = _storage_key(id, k);
            const auto prev_val = _db->get(key);
            set_res_t res{prev_val.transform([](const auto &v){ return v.size(); })};
            if (!val.empty()) {
                if (val != prev_val) {
                    auto info = info_get_or_throw(id);
                    if (prev_val) {
                        if (!info.del_bytes(prev_val->size())) [[unlikely]]
                            return res;
                    } else {
                        if (!(info.add_items(1) && info.add_bytes(34) && info.add_bytes(k.size()))) [[unlikely]]
                            return res;
                    }
                    if (!info.add_bytes(val.size())) [[unlikely]]
                        return res;
                    info_set(id, std::move(info));
                    _db->set(key, val);
                }
            } else if (prev_val) {
                auto info = info_get_or_throw(id);
                if (!(info.del_items(1) && info.del_bytes(34) && info.del_bytes(k.size()) && info.del_bytes(prev_val->size()))) [[unlikely]]
                    return res;
                info_set(id, std::move(info));
                _erase(key);
            }
            res.ok = true;
            return res;
        }

        accounts_t &operator=(accounts_t &&o) noexcept
        {
            _db = std::move(o._db);
            return *this;
        }

        accounts_t &operator=(const accounts_t &o)
        {
            _db = std::make_shared<storage::memory::db_t>();
            o._db->foreach([&](auto &&k, auto &&v) {
                _db->set(std::move(k), std::move(v));
            });
            return *this;
        }

        bool operator==(const accounts_t &o) const {
            return *_db == *o._db;
        }

        void foreach(const std::function<void(service_id_t, const service_info_t<CFG> &)> &obs) const {
            _db->foreach([&](auto &&k, auto &&v) {
                std::visit([&](const auto &ki) {
                    using T = std::decay_t<decltype(ki)>;
                    if constexpr (std::is_same_v<T, key_service_info_t>) {
                        obs(ki.service_id, jam::from_bytes<service_info_t<CFG>>(v));
                    }
                }, state_dict_t::key_info(k));
            });
        }

        [[nodiscard]] std::string diff(const accounts_t &o) const
        {
            std::set<uint8_vector> seen{};
            std::string diff{};
            auto out_it = std::back_inserter(diff);
            _db->foreach([&](auto &&k, auto &&v) {
                seen.emplace(k);
                const auto ov = o._db->get(k);
                if (!ov) {
                    out_it = fmt::format_to(out_it, "missing key: {}\n", k);
                } else if (v != ov) {
                    out_it = fmt::format_to(out_it, "key: {} expected: {} got: {}\n", k, v, ov);
                }
            });
            o._db->foreach([&](const auto &ok, const auto &) {
                if (!seen.contains(ok)) {
                    out_it = fmt::format_to(out_it, "extra key: {}\n", ok);
                }
            });
            return diff;
        }
    protected:
        template<typename> friend struct account_updates_t;
        storage::db_ptr_t _db{};

        template<typename V>
        static uint8_vector _encode(V v)
        {
            if constexpr (std::is_same_v<V, uint8_vector>) {
                return std::move(v);
            } else {
                encoder enc{v};
                return std::move(enc.bytes());
            }
        }

        template<typename V>
        static V _decode(const buffer bytes)
        {
            if constexpr (std::is_same_v<V, buffer>) {
                return bytes;
            } else if constexpr (std::is_same_v<V, uint8_vector>) {
                return bytes;
            } else {
                decoder dec{bytes};
                V res;
                dec.process(res);
                return res;
            }
        }

        void _erase(const state_key_t &k)
        {
            _db->erase(k);
        }

        template<typename V>
        std::optional<V> _get_coded(const state_key_t &k) const
        {
            auto v = _db->get(k);
            logger::trace("service::_get: key: {} val: {}", k, v);
            if (v) {
                return _decode<V>(*v);
            }
            return {};
        }

        template<typename V>
        void _set_coded(const state_key_t &trie_key, V val)
        {
            auto encoded_val = _encode(std::move(val));
            logger::trace("service::_set: key: {} val: {}", trie_key, val);
            _db->set(trie_key, encoded_val);
        }

        static state_key_t _info_key(const service_id_t service_id) {
            return state_dict_t::make_key(255U, service_id);
        }

        static state_key_t _lookup_key(const service_id_t service_id, const lookup_meta_map_key_t &k) {
            encoder enc{};
            enc.uint_fixed(4, k.length);
            enc.bytes() << k.hash;
            return state_dict_t::make_key(service_id, enc.bytes());
        }

        static state_key_t _preimage_key(const service_id_t service_id, const opaque_hash_t &k) {
            encoder enc{};
            enc.uint_fixed(4, (1ULL << 32U) - 2ULL);
            enc.bytes() << k;
            return state_dict_t::make_key(service_id, enc.bytes());
        }

        static state_key_t _storage_key(const service_id_t service_id, const buffer &k) {
            encoder enc{};
            enc.uint_fixed(4, (1ULL << 32U) - 1ULL);
            enc.bytes() << k;
            return state_dict_t::make_key(service_id, enc.bytes());
        }
    };

    template<typename CFG>
    struct account_updates_t: accounts_t<CFG> {
        account_updates_t(account_updates_t &&o) noexcept:
            accounts_t<CFG>{std::move(o)}
        {
        }

        // Snapshot the source's pending writes while sharing its base database.
        account_updates_t(const account_updates_t &o):
            accounts_t<CFG>{std::make_shared<storage::update::db_t>(o._updatedb())}
        {
        }

        account_updates_t(const accounts_t<CFG> &base):
            accounts_t<CFG>{std::make_shared<storage::update::db_t>(base._db)}
        {
        }

        account_updates_t &operator=(account_updates_t &&o) noexcept
        {
            accounts_t<CFG>::operator=(std::move(o));
            return *this;
        }

        // Copy pending writes while retaining the source's shared base database.
        account_updates_t &operator=(const account_updates_t<CFG> &o)
        {
            this->_db = std::make_shared<storage::update::db_t>(o._updatedb());
            return *this;
        }

        [[nodiscard]] account_updates_t fork() const
        {
            return account_updates_t{static_cast<const accounts_t<CFG> &>(*this)};
        }

        [[nodiscard]] bool base_contains(const service_id_t id) const
        {
            return _updatedb().base_contains(this->_info_key(id));
        }

        void consume_from(account_updates_t &&o)
        {
            _updatedb().consume_from(std::move(o._updatedb()));
        }

        void consume_from(account_updates_t &&o, auto &&include_service)
        {
            auto &dst = _updatedb();
            auto &src = o._updatedb();
            // Filter pending writes only, including info, storage, preimages, and lookup history.
            for (const auto &[key, value]: src.updates()) {
                const bool include = std::visit([&](const auto &info) -> bool {
                    if constexpr (requires { info.service_id; })
                        return include_service(info.service_id);
                    else
                        throw error("non-account key in account updates");
                }, state_dict_t::key_info(key));
                if (include)
                    dst.apply(key, value);
            }
            src.reset();
        }
    private:
        friend struct accounts_t<CFG>;

        storage::update::db_t &_updatedb()
        {
            return const_cast<storage::update::db_t &>(const_cast<const account_updates_t *>(this)->_updatedb());
        }

        const storage::update::db_t &_updatedb() const
        {
            return dynamic_cast<const storage::update::db_t &>(*this->_db);
        }
    };

    template<typename CFG>
    void accounts_t<CFG>::consume_from(account_updates_t<CFG> &&o)
    {
        auto &src = o._updatedb();
        for (const auto &[key, value]: src.updates()) {
            if (_db->get(key) != value) {
                if (value)
                    _db->set(key, *value);
                else
                    _db->erase(key);
            }
        }
        src.reset();
    }

    // Delta spans many trie entries, so stage it through an update overlay
    // rather than encoding it as one staged_value_t.
    template<typename CFG>
    struct staged_accounts_t: accounts_t<CFG> {
        using base_type = accounts_t<CFG>;

        explicit staged_accounts_t(storage::db_ptr_t db) noexcept:
            base_type{std::move(db)}
        {
        }

        [[nodiscard]] const accounts_t<CFG> &unmodified() const {
            if (_updates) [[unlikely]]
                throw error("access to unmodified staged accounts is impossible after an update!");
            return *this;
        }

        [[nodiscard]] account_updates_t<CFG> &update()
        {
            if (_updates) [[unlikely]]
                throw error("staged accounts can be updated only once per transaction");
            return _updates.emplace(static_cast<const base_type &>(*this));
        }

        void stage()
        {
            if (_updates)
                this->consume_from(std::move(*_updates));
        }

        void accept() noexcept
        {
            _updates.reset();
        }

        void reset() noexcept
        {
            _updates.reset();
        }
    private:
        std::optional<account_updates_t<CFG>> _updates{};
    };

    template<typename CFG>
    struct auth_queue_updates_t: std::map<core_index_t, auth_queue_t<CFG>> {
        using base_type = std::map<core_index_t, auth_queue_t<CFG>>;
        using base_type::base_type;

        void commit(auth_queues_t<CFG> &dst)
        {
            for (auto &&[c, q]: *this)
                dst[c] = std::move(q);
            this->clear();
        }
    };

    using service_provisions_t = std::multimap<service_id_t, byte_sequence_t>;

    // JAM (12.13)
    template<typename CFG>
    struct mutable_state_t {
        using chi_value_t = tracked_cow_value_t<privileges_t<CFG>>;

        account_updates_t<CFG> services; // d
        std::shared_ptr<validators_data_t<CFG>> iota{}; // i
        auth_queue_updates_t<CFG> phi{}; // q
        chi_value_t chi; // m, v, r, a, z

        mutable_state_t(const accounts_t<CFG> &base, const privileges_t<CFG> &c):
            services{base},
            chi{c}
        {
        }

        [[nodiscard]] mutable_state_t fork(const chi_value_t &chi_base) const
        {
            return mutable_state_t{*this, chi_base.fork()};
        }

        void consume_provisions(const time_slot_t<CFG> &tau_prime, service_provisions_t &&provisions);
    private:
        mutable_state_t(const mutable_state_t &o, chi_value_t forked_chi):
            services{o.services.fork()},
            iota{o.iota},
            phi{o.phi},
            chi{std::move(forked_chi)}
        {
        }
    };

    template<typename CFG>
    using deferred_transfer_metadata_t = byte_array_t<CFG::WT_transfer_memo_size>;

    // JAM (12.14)
    template<typename CFG>
    struct deferred_transfer_t {
        service_id_t source; // s
        service_id_t destination; // d
        balance_t amount; // a
        deferred_transfer_metadata_t<CFG> metadata; // m
        gas_t gas_limit; // g

        void serialize(auto &archive)
        {
            using namespace std::string_view_literals;
            archive.process("source"sv, source);
            archive.process("destination"sv, destination);
            archive.process("amount"sv, amount);
            archive.process("metadata"sv, metadata);
            archive.process("gas_limit"sv, gas_limit);
        }
    };
    template<typename CFG>
    using deferred_transfers_t = sequence_t<deferred_transfer_t<CFG>>;

    template<typename CFG>
    using deferred_transfers_span_t = std::span<const deferred_transfer_t<CFG>>;

    // JAM (B.7)
    template<typename CFG>
    struct accumulate_context_t {
        service_id_t service_id; // s
        mutable_state_t<CFG> state; // bold e
        service_id_t new_service_id = 0; // i
        deferred_transfers_t<CFG> transfers{}; // bold t
        optional_t<opaque_hash_t> result{}; // y
        service_provisions_t provisions{}; // p
        // Successful host-call targets; final contributions are derived after context selection.
        set_t<service_id_t> new_ids{};
        set_t<service_id_t> ejected_ids{};

        // st.services must be a fresh overlay over the invocation's initial accounts.
        accumulate_context_t(const service_id_t s, const entropy_t &eta0, const time_slot_t<CFG> &blk_slot, mutable_state_t<CFG> &&st):
            service_id{s},
            state{std::move(st)}
        {
            encoder enc{};
            enc.uint_varlen(s);
            enc.next_bytes(eta0);
            enc.uint_varlen(blk_slot.slot());
            const auto h = crypto::blake2b::digest(enc.bytes());
            const auto prev_id = jam::from_bytes<service_id_t>(static_cast<buffer>(h).subspan(0, sizeof(service_id_t)));
            new_service_id = check(gen_new_service_id(prev_id));
        }

        static service_id_t gen_new_service_id(const service_id_t prev_id)
        {
            return prev_id % ((1ULL << 32U) - CFG::S_min_public_service_index - (1ULL << 8U)) + CFG::S_min_public_service_index;
        }

        [[nodiscard]] service_id_t check(service_id_t i) const
        {
            // eq:newserviceindex: generated IDs are checked against the invocation's initial accounts.
            // Due to the limited size of RAM the number of services will always be less than 2^32 - 1
            // Thus, this loop will terminate in all cases.
            while (state.services.base_contains(i)) {
                i = gen_new_service_id(i - CFG::S_min_public_service_index + 1U);
            }
            return i;
        }
    };

    // JAM (12.19)
    struct accumulate_operand_t {
        opaque_hash_t work_package_hash; // p
        opaque_hash_t exports_root; // e
        opaque_hash_t authorizer_hash; // a
        opaque_hash_t payload_hash; // y
        varlen_uint_t<gas_t> accumulate_gas; // g
        work_exec_result_t result; // l
        byte_sequence_t auth_output; // t

        void serialize(auto &archive)
        {
            // (C.32)
            using namespace std::string_view_literals;
            archive.process("work_package_hash"sv, work_package_hash);
            archive.process("exports_root"sv, exports_root);
            archive.process("authorizer_hash"sv, authorizer_hash);
            archive.process("payload_hash"sv, payload_hash);
            archive.process("accumulate_gas"sv, accumulate_gas);
            archive.process("result"sv, result);
            archive.process("auth_output"sv, auth_output);
        }

        bool operator==(const accumulate_operand_t &o) const = default;
    };
    using accumulate_operands_t = sequence_t<accumulate_operand_t>;
    using accumulate_service_operands_t = std::map<service_id_t, accumulate_operands_t>;

    // (12.15) and (C.33)
    template<typename CFG>
    using accumulate_input_base_t = std::variant<accumulate_operand_t, deferred_transfer_t<CFG>>;

    template<typename CFG>
    struct accumulate_input_t: accumulate_input_base_t<CFG> {
        using base_type = accumulate_input_base_t<CFG>;
        using base_type::base_type;

        void serialize(auto &archive)
        {
            using namespace std::string_view_literals;
            static constexpr codec::variant_names_t<base_type> names {
                "operand"sv,
                "transfer"sv
            };
            archive.process(codec::as_variant<base_type>(*this, names));
        }
    };
    template<typename CFG>
    using accumulate_inputs_t = sequence_t<accumulate_input_t<CFG>>;

    // (12.20)
    template<typename CFG>
    struct accumulate_result_t {
        mutable_state_t<CFG> state; // e
        deferred_transfers_t<CFG> transfers{}; // t
        std::optional<opaque_hash_t> commitment{}; // y
        gas_t gas{}; // u
        service_provisions_t provisions{}; // p
        set_t<service_id_t> new_ids{};
        set_t<service_id_t> ejected_ids{};
        set_t<service_id_t> updated_foreign_ids{};

        accumulate_result_t(accumulate_context_t<CFG> &&ctx, gas_t gas_used);
    };

    template<typename CFG>
    using service_results_par_t = sequence_t<std::optional<accumulate_result_t<CFG>>>;

    template<typename CFG>
    using service_result_map_t = std::map<service_id_t, accumulate_result_t<CFG>>;

    struct err_accumulate_conflict_t final: error_t {
        explicit err_accumulate_conflict_t(): error_t{*this} {}
    };

    // JAM (12.15): B
    struct service_commitment_item_t {
        service_id_t service_id;
        opaque_hash_t hash;

        void serialize(auto &archive)
        {
            using namespace std::string_view_literals;
            archive.process("service_id"sv, service_id);
            archive.process("hash"sv, hash);
        }

        bool operator==(const service_commitment_item_t &) const = default;
        bool operator<(const service_commitment_item_t &o) const noexcept {
            if (service_id != o.service_id)
                return service_id < o.service_id;
            return hash < o.hash;
        }
    };
    struct service_commitments_t: set_t<service_commitment_item_t> {
        using base_type = set_t<service_commitment_item_t>;
        using base_type::base_type;

        [[nodiscard]] accumulate_root_t root() const {
            merkle::binary::value_list values{};
            if (!empty()) {
                values.reserve(size());
                for (const auto &[s_id, s_hash]: *this) {
                    encoder enc{};
                    enc.bytes().reserve(s_hash.size() + 4U);
                    enc.uint_fixed(4U, s_id);
                    enc << s_hash;
                    values.emplace_back(std::move(enc.bytes()));
                }
            }
            return merkle::binary::encode_keccak(values);
        }
    };

    // (12.15): U
    using services_gas_used_t = std::map<service_id_t, gas_t>;

    // JAM (12.17)
    template<typename CFG>
    struct delta_star_result_t {
        mutable_state_t<CFG> state; // e
        deferred_transfers_t<CFG> transfers{}; // t
        service_commitments_t commitments{}; // b
        services_gas_used_t gas_used{}; // u

        // Consume each invocation once, in ascending service-ID order, after conflict validation.
        void consume_from(service_id_t service_id, accumulate_result_t<CFG> &&o, const set_t<service_id_t> &ejected_ids);
    };

    // JAM (12.16)
    template<typename CFG>
    struct delta_plus_result_t {
        mutable_state_t<CFG> state; // e
        service_commitments_t commitments{}; // b
        services_gas_used_t gas_used{}; // u
        deferred_transfers_t<CFG> transfers{}; // t
        size_t num_accumulated = 0; // j

        void consume_from(delta_star_result_t<CFG> &&o);
    };

    template<typename CFG>
    struct accumulate_output_t {
        account_updates_t<CFG> delta;
        auth_queue_updates_t<CFG> phi{};
        std::shared_ptr<validators_data_t<CFG>> iota{};
        std::shared_ptr<privileges_t<CFG>> chi{};
        service_commitments_t theta{};
    };

    template<typename CFG=config_prod>
    struct state_base_t {
        using observer_t = storage::observer_t;

        storage::db_ptr_t db;
        staged_value_t<auth_pools_t<CFG>> alpha{db, 1U}; // authorizations
        staged_value_t<auth_queues_t<CFG>> phi{db, 2U}; // work authorizer queue
        staged_value_t<recent_blocks_t<CFG>> beta{db, 3U}; // most recent blocks
        staged_value_t<safrole_state_t<CFG>> gamma{db, 4U}; // safrole state
        staged_value_t<disputes_records_t> psi{db, 5U}; // judgements
        staged_value_t<entropy_buffer_t> eta{db, 6U};
        staged_value_t<validators_data_t<CFG>> iota{db, 7U};
        staged_value_t<validators_data_t<CFG>> kappa{db, 8U};
        staged_value_t<validators_data_t<CFG>> lambda{db, 9U};
        staged_value_t<availability_assignments_t<CFG>> rho{db, 10U}; // assigned work reports
        staged_value_t<time_slot_t<CFG>> tau{db, 11U};
        staged_value_t<privileges_t<CFG>> chi{db, 12U};
        staged_value_t<statistics_t<CFG>> pi{db, 13U};
        staged_value_t<ready_queue_t<CFG>> omega{db, 14U}; // JAM (12.3): work reports ready to be accumulated
        staged_value_t<accumulated_queue_t<CFG>> ksi{db, 15U}; // JAM (12.1): recently accumulated reports
        staged_value_t<service_commitments_t> theta{db, 16U}; // JAM (7.4): recent service accumulation commitments
        staged_accounts_t<CFG> delta{db}; // services

        template<typename F>
        void visit_staged(F f) {
            // Staging delta first releases its potentially large overlay early.
            f(delta);
            f(alpha);
            f(phi);
            f(beta);
            f(gamma);
            f(psi);
            f(eta);
            f(iota);
            f(kappa);
            f(lambda);
            f(rho);
            f(tau);
            f(chi);
            f(pi);
            f(omega);
            f(ksi);
            f(theta);
        }

        void foreach(const observer_t &obs) const
        {
            db->foreach([&](const auto &k, const auto &v) {
                obs(k, v);
            });
        }

        state_snapshot_t snapshot() const
        {
            state_snapshot_t snap{};
            foreach([&](const auto &k, const auto &v) {
                snap.emplace(k, v);
            });
            return snap;
        }
    };

    // (14.13)
    struct is_authorized_res_t {
        work_exec_result_t result{}; // t-bold
        gas_t gas_used{}; // g
    };

    template<typename CFG>
    struct refine_res_t {
        work_exec_result_t result{};
        segments_t<CFG> exports{};
        gas_t gas_used{};

        static refine_res_t bad(work_exec_result_t r, const gas_t gas_used, const size_t export_count) {
            return {
                .result = std::move(r),
                .exports = decltype(exports)(export_count),
                .gas_used = gas_used,
            };
        }
    };

    template<typename CFG>
    struct compute_work_report_res_t {
        work_report_t<CFG> work_report;
        segments_t<CFG> exports;

        void serialize(auto &archive) {
            using namespace std::string_view_literals;
            archive.process("work_report"sv, work_report);
            archive.process("exported_segments"sv, exports);
        }

        bool operator==(const compute_work_report_res_t &) const =default;
    };

    // JAM (4.4) - lowercase sigma
    // Simple state values are decoded lazily. All state components keep their
    // updates isolated and are staged together at the end of a successful
    // state transition.
    template<typename CFG>
    struct state_t: state_base_t<CFG> {
        state_t(storage::db_ptr_t db);
        state_t() = delete;
        state_t(const state_t &) = delete;

        static std::string decode_val(buffer key, buffer val);
        static header_t<CFG> make_genesis_header(const time_slot_t<CFG> &slot, const entropy_buffer_t &eta, const validators_data_t<CFG> &gamma_p);
        static header_t<CFG> make_genesis_header(const state_snapshot_t &, time_slot_t<CFG> slot={});
        header_t<CFG> make_genesis_header() const;
        state_t &operator=(const state_snapshot_t &o);
        state_t &operator=(const state_t &o) = delete;

        void stage();
        void accept() noexcept;   // after the surrounding database commit
        void rollback() noexcept; // together with a surrounding database rollback
        void reset_cache() noexcept;

        // (4.1): Kapital upsilon
        void apply(const block_t<CFG> &, ancestry_range_t<CFG>);

        // Static transition functions expose all state dependencies as parameters.
        // (4.5)
        static void tau_prime(time_slot_t<CFG> &tau, const time_slot_t<CFG> &blk_slot);
        // (4.6)
        static void beta_dagger(recent_blocks_t<CFG> &beta, const state_root_t &sr);
        // (4.17)
        static void beta_prime(recent_blocks_t<CFG> &new_beta, const header_hash_t &hh, const opaque_hash_t &ar,
            const time_slot_t<CFG> &slot, const reported_work_seq_t<CFG> &wp);
        // JAM (4.7)
        static void eta_prime(entropy_buffer_t &eta, const time_slot_t<CFG> &prev_tau, const time_slot_t<CFG> &blk_slot, const entropy_t &blk_entropy);
        // JAM (4.8)-(4.10)
        static safrole_output_data_t<CFG> update_safrole(
            safrole_state_t<CFG> &new_gamma,
            validators_data_t<CFG> &new_kappa,
            validators_data_t<CFG> &new_lambda,
            const entropy_buffer_t &new_eta, const ed25519_keys_set_t &new_offenders,
            const time_slot_t<CFG> &prev_tau, const validators_data_t<CFG> &prev_iota,
            const time_slot_t<CFG> &slot, const tickets_extrinsic_t<CFG> &extrinsic);
        // JAM (4.11)
        static offenders_mark_t psi_prime(disputes_records_t &new_psi, availability_assignments_t<CFG> &new_rho,
            const validators_data_t<CFG> &prev_kappa, const validators_data_t<CFG> &prev_lambda,
            const time_slot_t<CFG> &prev_tau, const disputes_extrinsic_t<CFG> &disputes
        );
        // JAM (4.19)
        template <std::ranges::input_range R>
        requires std::same_as<std::decay_t<std::ranges::range_reference_t<R>>, core_authorizer_t>
        static void alpha_prime(auth_pools_t<CFG> &new_alpha, const time_slot_t<CFG> &slot, R &&cas, const auth_queues_t<CFG> &new_phi)
        {
            // (8.3)
            for (const auto &ca: cas) {
                auto &pool = new_alpha.at(ca.core);
                auto pool_it = std::find(pool.begin(), pool.end(), ca.auth_hash);
                if (pool_it == pool.end()) [[unlikely]]
                    throw error{"a work report for core {} mentions an unknown auth_hash: {}", ca.core, ca.auth_hash};
                pool.erase(pool_it);
            }

            // JAM (8.2)
            for (auto &&[a_c, phi_c]: std::views::zip(new_alpha, new_phi)) {
                if (a_c.size() == a_c.max_size)
                    a_c.erase(a_c.begin());
                a_c.emplace_back(phi_c.at(slot.slot() % phi_c.size()));
            }
        }

        // JAM (4.20)
        static void pi_prime(validators_statistics_t<CFG> &new_pi_current, validators_statistics_t<CFG> &new_pi_last,
            const reports_output_data_t &report_res, const validators_data_t<CFG> &new_kappa,
            const time_slot_t<CFG> &prev_tau, const time_slot_t<CFG> &slot, validator_index_t val_idx, const extrinsic_t<CFG> &extrinsic);
        // JAM (4.12)-(4.15)
        static reports_output_data_t update_reports(
            availability_assignments_t<CFG> &new_rho,
            cores_statistics_t<CFG> &new_pi_cores,
            services_statistics_t &new_pi_services,
            const blocks_history_t<CFG> &new_beta,
            const entropy_buffer_t &new_eta, const ed25519_keys_set_t &new_psi,
            const validators_data_t<CFG> &new_kappa, const validators_data_t<CFG> &new_lambda,
            const ready_queue_t<CFG> &prev_omega, const accumulated_queue_t<CFG> &prev_ksi,
            const std::vector<work_package_hash_t> &prev_rho_packages, const auth_pools_t<CFG> &prev_alpha,
            const accounts_t<CFG> &prev_delta,
            ancestry_range_t<CFG> ancestry,
            const time_slot_t<CFG> &slot, const guarantees_extrinsic_t<CFG> &guarantees);

        static work_reports_t<CFG> rho_dagger_2(
            availability_assignments_t<CFG> &new_rho, cores_statistics_t<CFG> &tmp_pi_cores,
            const validators_data_t<CFG> &prev_kappa, size_t new_kappa_size,
            const time_slot_t<CFG> &slot, const header_hash_t &parent,
            const assurances_extrinsic_t<CFG> &assurances);

        // JAM (4.18)
        static void provide_preimages(account_updates_t<CFG> &new_delta, services_statistics_t &new_pi_services, const time_slot_t<CFG> &slot, const accounts_t<CFG> &prev_delta, const preimages_extrinsic_t &preimages);
        // JAM (4.16)
        static accumulate_output_t<CFG> accumulate(
            services_statistics_t &new_pi_services, ready_queue_t<CFG> &omega, accumulated_queue_t<CFG> &ksi,
            const entropy_t &new_eta0, const accounts_t<CFG> &prev_delta,
            const time_slot_t<CFG> &prev_tau, const privileges_t<CFG> &prev_chi,
            const time_slot_t<CFG> &blk_slot, const work_reports_t<CFG> &reports);

        static validators_data_t<CFG> capital_phi(const validators_data_t<CFG> &iota, const ed25519_keys_set_t &psi_o);
        bool operator==(const state_t &o) const noexcept;

        static void verify_all_signatures(const block_t<CFG> &blk, const time_slot_t<CFG> &prev_tau,
            const entropy_buffer_t &new_eta, const safrole_state_t<CFG> &new_gamma,
            const validators_data_t<CFG> &new_kappa, const validators_data_t<CFG> &new_lambda,
            const disputes_records_t &prev_psi, const validators_data_t<CFG> &prev_lambda,
            const typename header_t<CFG>::prepared_signatures_t &prepared_header_signatures);
        static void verify_assurance_signatures(const header_hash_t &parent, const validators_data_t<CFG> &validators, const assurances_extrinsic_t<CFG> &assurances);
        static void verify_dispute_signatures(const time_slot_t<CFG> &prev_tau,
            const validators_data_t<CFG> &prev_kappa, const validators_data_t<CFG> &prev_lambda,const disputes_extrinsic_t<CFG> &disputes);
        static void verify_guarantee_signatures(const time_slot_t<CFG> &new_tau, const entropy_buffer_t &new_eta,
            const validators_data_t<CFG> &new_kappa, const validators_data_t<CFG> &new_lambda,
            const ed25519_keys_set_t &new_psi_o, const guarantees_extrinsic_t<CFG> &guarantees);
        static void verify_ticket_signatures(const entropy_buffer_t &new_eta,
            const bandersnatch_ring_commitment_t &new_gamma_z, const tickets_extrinsic_t<CFG> &tickets);

        static is_authorized_res_t is_authorized(const work_package_t<CFG> &p, core_index_t c, const accounts_t<CFG> &services);
        static refine_res_t<CFG> refine(core_index_t c, uint16_t i, const work_package_t<CFG> &p,
            const byte_sequence_t &r, const sequence_t<segments_t<CFG>> &all_imports, uint16_t export_offset,
            const accounts_t<CFG> &services);
        static compute_work_report_res_t<CFG> compute_work_report(const work_package_t<CFG> &p, core_index_t c, segment_root_lookup_t l,
            validator_set_size_t<CFG> v, const accounts_t<CFG> &services);
    private:
        friend struct accumulate_test_access_t;

        using guarantor_assignments_t = sequence_t<core_index_t, CFG::V_validator_count_min, CFG::V_validator_count_max>;
        struct guarantors_t {
            guarantor_assignments_t guarantors;
            validators_data_t<CFG> validators;
        };

        static void _ring_commitment(bandersnatch_ring_commitment_t &res, const validators_data_t<CFG>::bandersnatch_list_type &);
        static keys_t<CFG> _fallback_key_sequence(const entropy_t &entropy, const validators_data_t<CFG> &kappa);
        static tickets_t<CFG> _permute_tickets(const tickets_accumulator_t<CFG> &gamma_a);
        static guarantor_assignments_t _guarantor_assignments(const entropy_t &e, const validators_data_t<CFG> &kappa, const time_slot_t<CFG> &slot);
        static guarantors_t _guarantors(const entropy_buffer_t &eta, const validators_data_t<CFG> &kappa, const validators_data_t<CFG> &lambda,
            const ed25519_keys_set_t &psi_o, const time_slot_t<CFG> &g_slot, const time_slot_t<CFG> &blk_slot);

        static delta_plus_result_t<CFG> accumulate_delta_plus(
            gas_t gas_limit, std::span<const work_report_t<CFG>> reports,
            const accounts_t<CFG> &prev_delta, const privileges_t<CFG> &prev_chi,
            const time_slot_t<CFG> &slot, const entropy_t &new_eta0
        );
        static delta_star_result_t<CFG> accumulate_delta_star(
            mutable_state_t<CFG> init_state,
            const time_slot_t<CFG> &slot,
            const entropy_t &new_eta0,
            const std::span<const work_report_t<CFG>> &reports,
            const deferred_transfers_span_t<CFG> &transfers,
            const free_services_t *free_services);
        static accumulate_result_t<CFG> accumulate_delta_one(
            mutable_state_t<CFG> state, // e
            const time_slot_t<CFG> &slot,
            const entropy_t &new_eta0,
            const service_id_t service_id, // s
            const std::span<const work_report_t<CFG>> &reports, // r
            const deferred_transfers_span_t<CFG> &transfers, // t
            const free_services_t *free_services); // f
    };
}
