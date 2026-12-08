#pragma once
/* This file is part of TurboJam project: https://github.com/r2rationality/turbojam/
 * Copyright (c) 2025 R2 Rationality OÜ (info at r2rationality dot com)
 * This code is distributed under the license specified in:
 * https://github.com/r2rationality/turbojam/blob/main/LICENSE */

#include <utility>
#include <turbo/common/logger.hpp>
#include "host-call.hpp"
#include "machine.hpp"
#include "state.hpp"

#include <boost/thread/future.hpp>

namespace turbo::jam {
    template<typename CFG>
    struct fetch_params_t {
        const work_package_t<CFG> *package = nullptr; // GP p
        const opaque_hash_t *nonce = nullptr; // GP n
        const byte_sequence_t *auth_output = nullptr; // GP r-bold
        const uint16_t *refined_item_index = nullptr; // i
        const sequence_t<segments_t<CFG>> *imports = nullptr; // GP i-bold-dash
        const segments_t<CFG> *extrinsics = nullptr; // GP x-bold-dash
        const accumulate_inputs_t<CFG> *inputs = nullptr; // GP o
        const deferred_transfers_t<CFG> *transfers = nullptr; // GP t
    };

    template<typename CFG>
    struct host_service_params_base_t {
        machine::machine_t &m;
        fetch_params_t<CFG> fetch;
        account_updates_t<CFG> *services = nullptr;
        std::optional<service_id_t> service_id{};
        std::optional<time_slot_t<CFG>> slot{};
    };

    template<typename CFG>
    struct host_service_params_ext_t {
        account_updates_t<CFG> &services;
        service_id_t service_id;
        time_slot_t<CFG> slot;
    };

    template<typename CFG>
    struct host_service_base_t {
        host_service_base_t(host_service_params_base_t<CFG> params);
    protected:
        const host_service_params_base_t<CFG> _p;

        void _write_memory(const machine::register_val_t offset, const buffer data)
        {
            // A failed host call must not write a prefix before faulting on a later page.
            if (auto ex = _p.m.mem_writable(offset, data.size()); ex) [[unlikely]]
                throw std::move(*ex);
            _p.m.mem_write(offset, data);
        }

        template<typename F>
        [[nodiscard]] machine::host_call_res_t _safe_call(F &&f) noexcept
        {
            try {
                f();
            } catch (const err_bad_service_id_t &) {
                _p.m.set_reg(7, machine::host_call_res_t::none);
                return std::monostate {};
            } catch (machine::exit_out_of_gas_t &ex) {
                return machine::exit_out_of_gas_t { std::move(ex) };
            } catch (const machine::exit_page_fault_t &ex) {
                logger::trace("host call page fault: service={} pc={:#x} gas_remaining={} fault_addr={:#x}",
                    _p.service_id, _p.m.pc(), _p.m.gas(), ex.addr);
                return machine::exit_panic_t {};
            } catch (const std::exception &ex) {
                logger::error("host call failed with error: {}", ex.what());
                return machine::exit_panic_t {};
            } catch (...) {
                logger::error("host call failed with unknown error");
                return machine::exit_panic_t {};
            }
            return std::monostate {};
        }

        void _consume_octet_rated_gas(const uint32_t rate, const uint64_t octets, const gas_t base_cost=0ULL)
        {
            if (rate != 0) [[likely]] {
                const uint64_t whole = octets / 1024ULL;
                const uint64_t tail = ((octets % 1024ULL) * uint64_t{rate} + 1023ULL) / 1024ULL;
                const auto max_rated = std::numeric_limits<gas_t>::max() - base_cost;
                if (tail > max_rated || whole > (max_rated - tail) / rate) {
                    this->_p.m.set_gas(0);
                    throw machine::exit_out_of_gas_t{};
                }
                this->_p.m.consume_gas(base_cost + whole * rate + tail);
            } else {
                this->_p.m.consume_gas(base_cost);
            }
        }

        void _consume_count_rated_gas(const uint32_t rate, const uint64_t count, const gas_t base_cost=0ULL)
        {
            if (rate != 0) [[likely]] {
                const auto max_rated = std::numeric_limits<gas_t>::max() - base_cost;
                if (rate != 0 && count > max_rated / rate) {
                    this->_p.m.set_gas(0);
                    throw machine::exit_out_of_gas_t{};
                }
                this->_p.m.consume_gas(base_cost + count * rate);
            } else {
                this->_p.m.consume_gas(base_cost);
            }
        }

        // General functions
        void gas();
        void grow_heap();
        void fetch();
        void log();
    };

    template<typename CFG>
    struct host_service_ext_t: host_service_base_t<CFG> {
        host_service_ext_t(host_service_params_base_t<CFG> p, host_service_params_ext_t<CFG> e):
            host_service_base_t<CFG>{std::move(p)},
            _e{std::move(e)}
        {}
    protected:
        struct service_lookup_res_t {
            service_id_t id;
            std::optional<service_info_t<CFG>> account;
        };

        const host_service_params_ext_t<CFG> _e;

        // helper methods
        service_info_t<CFG> _service_info() const;
        service_lookup_res_t _get_service(machine::register_val_t id);

        // General functions
        void lookup();
        void read();
        void write();
        void info();
    };

    template<typename CFG>
    struct host_service_is_authorized_t: host_service_base_t<CFG> {
        using base_type = host_service_base_t<CFG>;
        using base_type::base_type;

        host_service_is_authorized_t(host_service_params_base_t<CFG> params);
        [[nodiscard]] machine::host_call_res_t call(machine::register_val_t id) noexcept;
    };

    struct inner_machines_t {
        using ptr_type = std::unique_ptr<machine::machine_t>;
        using machines_map_t = std::unordered_map<size_t, ptr_type>;

        [[nodiscard]] size_t size() const noexcept {
            return _machines.size();
        }

        [[nodiscard]] size_t add(ptr_type machine) {
            const auto id = _next_id();
            if (const auto [it, created] = _machines.try_emplace(id, std::move(machine)); !created) [[unlikely]]
                throw error{"internal error: a duplicate internal machine with id {}", id};
            return id;
        }

        [[nodiscard]] machine::machine_t *find(const size_t id) noexcept {
            machine::machine_t *res = nullptr;
            if (const auto it = _machines.find(id); it != _machines.end()) [[likely]] {
                res = it->second.get();
            }
            return res;
        }

        std::optional<machine::register_val_t> erase(const size_t id) {
            std::optional<machine::register_val_t> res{};
            if (const auto it = _machines.find(id); it != _machines.end()) [[likely]] {
                res.emplace(it->second->pc());
                _machines.erase(it);
                _free_ids.emplace(id);
            }
            return res;
        }
    private:
        size_t _new_id = 0;
        std::set<size_t> _free_ids{};
        machines_map_t _machines{};

        size_t _next_id()
        {
            if (!_free_ids.empty()) {
                const auto res = *_free_ids.begin();
                _free_ids.erase(_free_ids.begin());
                return res;
            }
            return _new_id++;
        }
    };

    template<typename CFG>
    struct host_service_refine_t: protected host_service_ext_t<CFG> {
        host_service_refine_t(host_service_params_base_t<CFG> p, host_service_params_ext_t<CFG> e, uint16_t export_offset);
        [[nodiscard]] machine::host_call_res_t call(machine::register_val_t id) noexcept;
    private:
        const uint16_t _export_offset = 0; // sigma
        inner_machines_t _machines{}; // m_bold
        segments_t<CFG> _exports{}; // e_bold

        void historical_lookup();
        void export_();
        void machine();
        void peek();
        void poke();
        void pages();
        void invoke();
        void expunge();
    };

    template<typename CFG>
    struct host_service_accumulate_t: protected host_service_ext_t<CFG> {
        host_service_accumulate_t(host_service_params_base_t<CFG> p, host_service_params_ext_t<CFG> e,
            accumulate_context_t<CFG> &ctx_ok, accumulate_context_t<CFG> &ctx_err);
        [[nodiscard]] machine::host_call_res_t call(machine::register_val_t id) noexcept;
    private:
        accumulate_context_t<CFG> &_ok;
        accumulate_context_t<CFG> &_err;

        void bless();
        void assign();
        void designate();
        void checkpoint();
        void new_();
        void upgrade();
        void transfer();
        void eject();
        void query();
        void solicit();
        void forget();
        void yield();
        void provide();
    };
}
