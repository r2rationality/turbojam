/* This file is part of TurboJam project: https://github.com/r2rationality/turbojam/
 * Copyright (c) 2025-2026 R2 Rationality OÜ (info at r2rationality dot com)
 * This code is distributed under the license specified in:
 * https://github.com/r2rationality/turbojam/blob/main/LICENSE */

#include <algorithm>
#include <ark-vrf.hpp>
#include <boost/container/static_vector.hpp>
#include <iterator>
#include <limits>
#include <numeric>
#include <ranges>
#include <type_traits>
#include <unordered_set>
#include <ed25519-consensus.hpp>
#include <turbo/common/timer.hpp>
#include <turbo/crypto/blake2b.hpp>
#include <turbo/crypto/keccak.hpp>
#include <turbo/jam/shuffle.hpp>
#include <turbo/jam/host-service.hpp>
#include "types/errors.hpp"
#include "state.hpp"
#include "triedb.hpp"

namespace turbo::jam {
    template<typename CFG>
    header_t<CFG> state_t<CFG>::make_genesis_header(const time_slot_t<CFG> &slot, const entropy_buffer_t &eta, const validators_data_t<CFG> &gamma_p)
    {
        // Genesis Block Header expectations from here: https://docs.jamcha.in/basics/genesis-config
        header_t<CFG> h{
            .slot = slot,
            .epoch_mark = epoch_mark_t<CFG>{eta[1], eta[2], gamma_p},
            .author_index = 0xFFFFU
        };
        return h;
    }

    template<typename CFG>
    header_t<CFG> state_t<CFG>::make_genesis_header(const state_snapshot_t &snap, time_slot_t<CFG> slot)
    {
        const auto gamma = jam::from_bytes<typename decltype(state_t::gamma)::element_type>(snap.at(state_dict_t::make_key(4U)));
        const auto eta = jam::from_bytes<typename decltype(state_t::eta)::element_type>(snap.at(state_dict_t::make_key(6U)));
        return make_genesis_header(slot, eta, gamma.p);
    }

    template<typename CFG>
    header_t<CFG> state_t<CFG>::make_genesis_header() const
    {
        return make_genesis_header(0, this->eta.unmodified(), this->gamma.unmodified().p);
    }

    struct ark_vrf_initializer_t {
        explicit ark_vrf_initializer_t() {
            const auto path = file::install_path("data/zcash-srs-2-11-uncompressed.bin");
            if (const auto rc = ark_vrf::init(path); rc != 0) [[unlikely]]
                throw error("ark_vrf_cpp::init() failed: path: {} return code: {}", path, rc);
        }

        static void init()
        {
            static ark_vrf_initializer_t initializer{};
        }
    };

    template <typename CFG> state_t<CFG>::state_t(storage::db_ptr_t db): state_base_t<CFG>{std::move(db)} {
        ark_vrf_initializer_t::init();
    }

    template <typename CFG>
    void state_t<CFG>::_ring_commitment(bandersnatch_ring_commitment_t &res, const validators_data_t<CFG>::bandersnatch_list_type &vkeys)
    {
        ark_vrf_initializer_t::init();
        if (ark_vrf::ring_commitment(CFG::V_validator_count_max, res, buffer{reinterpret_cast<const uint8_t *>(vkeys.data()), sizeof(vkeys[0]) * vkeys.size()}) != 0) [[unlikely]]
            throw error("failed to generate a ring commitment!");
    }

    // (6.26)
    template<typename CFG>
    keys_t<CFG> state_t<CFG>::_fallback_key_sequence(const entropy_t &entropy, const validators_data_t<CFG> &kappa)
    {
        static_assert(std::endian::native == std::endian::little);
        keys_t<CFG> res;
        byte_array<sizeof(entropy) + sizeof(uint32_t)> preimage;
        memcpy(preimage.data(), entropy.data(), entropy.size());
        uint32_t &i = *reinterpret_cast<uint32_t *>(preimage.data() + entropy.size());
        for (i = 0; i < res.size(); ++i) {
            const auto h = crypto::blake2b::digest(preimage);
            const auto next_k = *reinterpret_cast<const uint32_t *>(h.data()) % kappa.size();
            res[i] = kappa[next_k].bandersnatch;
        }
        return res;
    }

    // (6.25): Z
    template<typename CFG>
    tickets_t<CFG> state_t<CFG>::_permute_tickets(const tickets_accumulator_t<CFG> &gamma_a)
    {
        tickets_t<CFG> tickets;
        static_assert(!tickets.empty() && tickets.size() % 2U == 0U);
        if (gamma_a.size() != tickets.size()) [[unlikely]]
            throw error{"unexpected size of gamma.a: got: {} expected: {}", gamma_a.size(), tickets.size()};
        auto left = gamma_a.begin();
        auto right = std::prev(gamma_a.end());
        for (size_t i = 0; i < tickets.size(); ++i) {
            tickets[i] = i & 1U ? *right-- : *left++;
        }
        return tickets;
    }

    // (6.14)
    template<typename CFG>
    validators_data_t<CFG> state_t<CFG>::capital_phi(const validators_data_t<CFG> &iota, const ed25519_keys_set_t &psi_o)
    {
        if (psi_o.empty())
            return iota;
        typename validators_data_t<CFG>::storage_type res{};
        res.reserve(iota.size());
        for (size_t i = 0; i < iota.size(); ++i) {
            const auto &v = iota[i];
            res.emplace_back(psi_o.contains(v.ed25519) ? validator_data_t{} : v);
        }
        return {std::move(res)};
    }

    template<typename CFG>
    safrole_output_data_t<CFG> state_t<CFG>::update_safrole(
        safrole_state_t<CFG> &gamma, validators_data_t<CFG> &kappa, validators_data_t<CFG> &lambda,
        const entropy_buffer_t &new_eta, const ed25519_keys_set_t &new_offenders,
        const time_slot_t<CFG> &prev_tau, const validators_data_t<CFG> &prev_iota,
        const time_slot_t<CFG> &blk_slot, const tickets_extrinsic_t<CFG> &extrinsic)
    {
        if (blk_slot.epoch_slot() >= CFG::Y_ticket_submission_end && !extrinsic.empty()) [[unlikely]]
            throw err_unexpected_ticket_t{};

        safrole_output_data_t<CFG> res{};

        if (blk_slot.epoch() > prev_tau.epoch()) [[unlikely]] {
            // JAM Paper (6.13)
            lambda = kappa;
            kappa = gamma.p;
            gamma.p = capital_phi(prev_iota, new_offenders);
            // Ring VRF spec is order-dependent, so can't rely on gamma.p.bandersnatch_keys()
            if (kappa.bandersnatch_list() != gamma.p.bandersnatch_list()) [[unlikely]]
                _ring_commitment(gamma.z, gamma.p.bandersnatch_list());

            // JAM Paper (6.27) - epoch marker
            res.epoch_mark.emplace(new_eta[1], new_eta[2]);
            res.epoch_mark->validators.reserve(gamma.p.size());
            for (size_t ki = 0; ki < gamma.p.size(); ++ki) {
                res.epoch_mark->validators.emplace_back(gamma.p[ki].bandersnatch, gamma.p[ki].ed25519);
            }
        }

        // JAM (6.24)
        if (blk_slot.epoch() == prev_tau.epoch() + 1
                && prev_tau.epoch_slot() >= CFG::Y_ticket_submission_end
                && gamma.a.size() == CFG::E_epoch_length) {
            gamma.s = _permute_tickets(gamma.a);
        } else if (blk_slot.epoch() != prev_tau.epoch()) {
            // since the update operates on a copy of the state
            // eta[2] and kappa are the updated "prime" values
            gamma.s = _fallback_key_sequence(new_eta[2], kappa);
        }

        // JAM Paper (6.28) - winning-tickets marker
        if (blk_slot.epoch() == prev_tau.epoch()
                && prev_tau.epoch_slot() < CFG::Y_ticket_submission_end
                && blk_slot.epoch_slot() >= CFG::Y_ticket_submission_end && gamma.a.size() == CFG::E_epoch_length) {
            res.tickets_mark.emplace(_permute_tickets(gamma.a));
        }

        // JAM Paper (6.34)
        if (blk_slot.epoch() > prev_tau.epoch()) [[unlikely]]
            gamma.a.clear();

        if (!extrinsic.empty()) {
            // (6.34)
            for (const auto &t: extrinsic) {
                if (t.attempt >= CFG::N_ticket_attempts(CFG::E_epoch_length, gamma.p.size())) [[unlikely]]
                    throw err_bad_ticket_attempt_t{};
            }
            std::optional<ticket_body_t> prev_ticket{};
            for (const auto &t: extrinsic) {
                ticket_body_t tb{};
                tb.attempt = t.attempt;
                if (ark_vrf::ring_vrf_output(tb.id, t.signature) != 0) [[unlikely]]
                    throw err_bad_ticket_proof_t{};
                if (prev_ticket && *prev_ticket >= tb) [[unlikely]]
                    throw err_bad_ticket_order_t{};
                prev_ticket = tb;
                const auto [it, created] = gamma.a.emplace(std::move(tb));
                if (!created) [[unlikely]]
                    throw err_duplicate_ticket_t{};
                // (6.35)
                if (numeric_cast<size_t>(it - gamma.a.begin()) >= CFG::E_epoch_length) [[unlikely]]
                    throw err_unexpected_ticket_t{};
            }

            if (gamma.a.size() > CFG::E_epoch_length) [[unlikely]]
                gamma.a.erase(gamma.a.begin() + CFG::E_epoch_length, gamma.a.end());
        }

        return res;
    }

    template<typename CFG>
    void state_t<CFG>::provide_preimages(account_updates_t<CFG> &accs, services_statistics_t &new_pi_services,
        const time_slot_t<CFG> &slot, const accounts_t<CFG> &prev_accs, const preimages_extrinsic_t &preimages)
    {
        const preimage_t *prev = nullptr;
        for (const auto &p: preimages) {
            if (prev && *prev >= p) [[unlikely]]
                throw err_preimages_not_sorted_or_unique_t{};
            prev = &p;
            // According to GP (12.4) validity is checked against the prior state
            // When the image is not necessary due to accumulation effects such images are simply disregarded
            {
                const auto prev_info = prev_accs.info_get(p.requester);
                if (!prev_info) [[unlikely]]
                    throw err_bad_service_id_t{};
            }
            const lookup_meta_map_key_t key{crypto::blake2b::digest<opaque_hash_t>(p.blob), static_cast<uint32_t>(p.blob.size())};
            {
                auto prev_l_val = prev_accs.lookup_get(p.requester, key);
                if (!prev_l_val) [[unlikely]]
                    throw err_preimage_unneeded_t{};
                if (!prev_l_val->empty()) [[unlikely]]
                    throw err_preimage_unneeded_t{};
            }

            auto l_val = accs.lookup_get(p.requester, key);
            if (accs.info_get(p.requester) && l_val && l_val->empty()) [[likely]] {
                l_val->emplace_back(slot);
                accs.lookup_set(p.requester, key, std::move(*l_val));
                accs.preimage_set(p.requester, key.hash, uint8_vector{p.blob});
            }
            {
                auto &s_stats = new_pi_services[p.requester];
                ++s_stats.provided_count;
                s_stats.provided_size += p.blob.size();
            }
        }
    }

    template<typename CFG>
    void state_t<CFG>::eta_prime(entropy_buffer_t &eta, const time_slot_t<CFG> &prev_tau,
        const time_slot_t<CFG> &blk_slot, const entropy_t &blk_entropy)
    {
        byte_array<sizeof(eta[0]) + sizeof(blk_entropy)> eta_preimage;
        memcpy(eta_preimage.data(), eta[0].data(), eta[0].size());
        memcpy(eta_preimage.data() + eta[0].size(), blk_entropy.data(), blk_entropy.size());
        if (blk_slot.epoch() > prev_tau.epoch()) [[unlikely]] {
            // JAM Paper (6.23)
            eta[3] = eta[2];
            eta[2] = eta[1];
            eta[1] = eta[0];
        }
        crypto::blake2b::digest(eta[0], eta_preimage);
    }

    template<typename CFG>
    void state_t<CFG>::pi_prime(validators_statistics_t<CFG> &new_pi_current, validators_statistics_t<CFG> &new_pi_last,
        const reports_output_data_t &reports_res, const validators_data_t<CFG> &new_kappa, const time_slot_t<CFG> &prev_tau,
        const time_slot_t<CFG> &slot, validator_index_t val_idx, const extrinsic_t<CFG> &extrinsic)
    {
        // assurances refer to the previous block's validator set
        for (const auto &a: extrinsic.assurances) {
            ++new_pi_current.at(a.validator_index).assurances;
        }
        if (slot.epoch() > prev_tau.epoch()) {
            new_pi_last = new_pi_current;
            new_pi_current.clear();
            new_pi_current.resize(new_kappa.size());
        }
        if (val_idx >= new_pi_current.size()) [[unlikely]]
            throw err_bad_validator_index_t{};
        auto &stats = new_pi_current[val_idx];
        ++stats.blocks;
        stats.tickets += extrinsic.tickets.size();
        stats.pre_images += extrinsic.preimages.size();
        for (const auto &p: extrinsic.preimages) {
            stats.pre_images_size += p.blob.size();
        }
        for (size_t vi = 0; vi < new_pi_current.size(); ++vi) {
            if (reports_res.reporters.contains(new_kappa[vi].ed25519))
                ++new_pi_current[vi].guarantees;
        }
    }

    template<typename CFG>
    state_t<CFG>::guarantor_assignments_t state_t<CFG>::_guarantor_assignments(const entropy_t &e, const validators_data_t<CFG> &kappa, const time_slot_t<CFG> &slot)
    {
        // (11.19) + (11.20)
        guarantor_assignments_t ga{};
        ga.reserve(kappa.size());
        for (size_t vi = 0; vi < kappa.size(); ++vi) {
            ga.emplace_back(numeric_cast<core_index_t>(vi / CFG::validator_factor));
        }
        shuffle::with_entropy_inplace(ga, e);
        const auto shift = slot.epoch_slot() / CFG::R_core_assignment_rotation_period;
        for (size_t vi = 0; vi < ga.size(); ++vi) {
            ga[vi] = (ga[vi] + shift) % (kappa.size() / CFG::validator_factor);
        }
        return ga;
    }

    template<typename CFG>
    state_t<CFG>::guarantors_t state_t<CFG>::_guarantors(const entropy_buffer_t &eta,
        const validators_data_t<CFG> &kappa, const validators_data_t<CFG> &lambda,
        const ed25519_keys_set_t &psi, const time_slot_t<CFG> &g_slot, const time_slot_t<CFG> &blk_slot)
    {
        const auto same_rotation = g_slot.slot() / CFG::R_core_assignment_rotation_period == blk_slot.slot() / CFG::R_core_assignment_rotation_period;
        if (same_rotation) // (11.21)
            return {_guarantor_assignments(eta[2], kappa, blk_slot), capital_phi(kappa, psi)};
        // (11.22)
        const auto base_slot = blk_slot.slot() - CFG::R_core_assignment_rotation_period;
        const auto same_epoch = base_slot / CFG::E_epoch_length == blk_slot.slot() / CFG::E_epoch_length;
        const auto &[e, k] = same_epoch ? std::tie(eta[2], kappa) : std::tie(eta[3], lambda);
        return {_guarantor_assignments(e, k, base_slot), capital_phi(k, psi)};
    }

    template<typename CFG>
    static void accumulate_edit_queue(ready_queue_item_t<CFG> &queue, const set_t<work_package_hash_t> &known_reports)
    {
        if (!known_reports.empty()) {
            auto out = queue.begin();
            for (auto it = queue.begin(); it != queue.end(); ++it) {
                if (known_reports.contains(it->report.package_spec.hash))
                    continue;
                const auto removed = std::ranges::remove_if(it->dependencies, [&](const auto &hash) {
                    return known_reports.contains(hash);
                });
                it->dependencies.erase(removed.begin(), removed.end());
                if (out != it)
                    *out = std::move(*it);
                ++out;
            }
            queue.erase(out, queue.end());
        }
    }

    template<typename CFG>
    static work_reports_t<CFG> accumulate_queue_ready(ready_queue_item_t<CFG> &queue)
    {
        work_reports_t<CFG> ready{};
        ready.reserve(queue.size());
        set_t<work_package_hash_t> ready_hashes{};
        while (!queue.empty()) {
            ready_hashes.clear();
            for (const auto &[report, dependencies]: queue) {
                if (dependencies.empty()) {
                    ready.emplace_back(report);
                    ready_hashes.emplace(report.package_spec.hash);
                }
            }
            if (ready_hashes.empty())
                break;
            accumulate_edit_queue(queue, ready_hashes);
        }
        return ready;
    }

    // (12.20)
    static service_id_t accumulate_capital_r(service_id_t o, service_id_t a, service_id_t b) {
        if (a == o)
            return b;
        return a;
    }

    template<typename CFG>
    void mutable_state_t<CFG>::consume_provisions(const time_slot_t<CFG> &tau_prime, service_provisions_t &&provisions) {
        for (auto &&[s_id, blob]: provisions) {
            if (const auto s_info = services.info_get(s_id); !s_info) [[unlikely]]
                continue;
            if (blob.size() > std::numeric_limits<decltype(lookup_meta_map_key_t::length)>::max()) [[unlikely]]
                throw error{"a code preimage is too big!"};
            const lookup_meta_map_key_t lk{crypto::blake2b::digest<opaque_hash_t>(blob), static_cast<decltype(lookup_meta_map_key_t::length)>(blob.size())};
            const auto l_info = services.lookup_get(s_id, lk);
            if (!l_info || !l_info->empty()) [[unlikely]]
                continue;
            services.lookup_set(s_id, lk, {tau_prime});
            services.preimage_set(s_id, lk.hash, std::move(blob));
        }
    }

    template<typename CFG>
    accumulate_result_t<CFG>::accumulate_result_t(accumulate_context_t<CFG> &&ctx, const gas_t gas_used):
        state{std::move(ctx.state)},
        transfers{std::move(ctx.transfers)},
        commitment{std::move(ctx.result)},
        gas{gas_used},
        provisions{std::move(ctx.provisions)}
    {
        // (12.19)
        const auto classify = [&](const service_id_t id) {
            const bool survives = state.services.contains(id);
            if (id == ctx.service_id && survives)
                return; // Self contributes to n_s separately, even when it made no writes.
            const bool existed = state.services.base_contains(id);
            if (survives && !existed)
                new_ids.emplace(id);
            else if (!survives && existed)
                ejected_ids.emplace(id);
            else
                updated_foreign_ids.emplace(id); // eject-then-recreate by the registrar
        };
        for (const auto id: ctx.new_ids)
            classify(id);
        for (const auto id: ctx.ejected_ids)
            if (!ctx.new_ids.contains(id))
                classify(id);
    }

    // (B.13)
    template<typename CFG>
    static accumulate_result_t<CFG> accumulate_delta_one_combine(const service_id_t service_id, const gas_t gas_used, machine::invocation_result_base_t &&res,
        accumulate_context_t<CFG> &&ok_ctx, accumulate_context_t<CFG> &&err_ctx)
    {
        return std::visit([&](auto &&rv) -> accumulate_result_t<CFG> {
            using T = std::decay_t<decltype(rv)>;
            if constexpr (std::is_same_v<T, machine::exit_panic_t> || std::is_same_v<T, machine::exit_out_of_gas_t>) {
                logger::trace("accumulate_delta_one {} failed: reason={} gas_used={}", service_id,
                    std::is_same_v<T, machine::exit_panic_t> ? "panic" : "out-of-gas", gas_used);
                return {std::move(err_ctx), gas_used};
            } else if (rv.size() == sizeof(opaque_hash_t)) {
                logger::trace("accumulate_delta_one {} returned a hash: {} gas used: {}", service_id, rv, gas_used);
                ok_ctx.result.emplace(static_cast<buffer>(rv));
                return {std::move(ok_ctx), gas_used};
            } else {
                logger::trace("accumulate_delta_one {} completed with a non-hash of size: {} gas used: {}", service_id, rv.size(), gas_used);
                return {std::move(ok_ctx), gas_used};
            }
        }, std::move(res));
    }

    template<typename CFG>
    accumulate_result_t<CFG> state_t<CFG>::accumulate_delta_one(
        mutable_state_t<CFG> state, // e
        const time_slot_t<CFG> &slot,
        const entropy_t &new_eta0,
        const service_id_t service_id, // s
        const std::span<const work_report_t<CFG>> &reports, // r
        const deferred_transfers_span_t<CFG> &transfers, // t
        const free_services_t *free_services) // f
    {
        logger::trace("accumulate_delta_one {} invocation t-count: {} r-count: {}",
            service_id, transfers.size(), reports.size());

        accumulate_inputs_t<CFG> inputs{};
        balance_t transfer_sum = 0;
        gas_t gas_limit = 0;
        {
            for (const auto &t: transfers) {
                if (service_id == t.destination) {
                    inputs.emplace_back(t);
                    gas_limit += t.gas_limit;
                    transfer_sum += t.amount;
                }
            }
            for (const auto &r: reports) {
                for (const auto &r_r: r.results) {
                    if (service_id == r_r.service_id) {
                        inputs.emplace_back(
                            accumulate_operand_t{
                                .work_package_hash=r.package_spec.hash, // p
                                .exports_root=r.package_spec.exports_root, // e
                                .authorizer_hash=r.authorizer_hash, // a
                                .payload_hash=r_r.payload_hash, // y
                                .accumulate_gas=r_r.accumulate_gas, // g
                                .result=r_r.result, // l
                                .auth_output=r.auth_output
                            }
                        );
                        gas_limit += r_r.accumulate_gas;
                    }
                }
            }
            if (free_services) {
                if (const auto fs_it = free_services->find(service_id); fs_it != free_services->end()) {
                    gas_limit += fs_it->second;
                }
            }
        }

        accumulate_context_t<CFG> ctx_err{service_id, new_eta0, slot, std::move(state)};
        if (auto info = ctx_err.state.services.info_get(service_id); info) {
            if (transfer_sum) {
                info->balance += transfer_sum;
                ctx_err.state.services.info_set(service_id, *info);
            }

            const auto code = ctx_err.state.services.preimage_get(service_id, info->code_hash);
            if (!code) [[unlikely]] {
                logger::trace("accumulate_delta_one {}: preimage for code hash {} is not available!", service_id, info->code_hash);
            } else [[likely]] {
                const auto code_hash = crypto::blake2b::digest(*code);
                if (code_hash != info->code_hash) [[unlikely]]
                    throw error{"the blob registered for code hash {} has hash {}", info->code_hash, code_hash};
                auto ctx_ok = ctx_err;

                encoder arg_enc{};
                arg_enc.uint_varlen(slot.slot());
                arg_enc.uint_varlen(service_id);
                arg_enc.uint_varlen(inputs.size());
                logger::trace("accumulate_delta_one {} invocation input-count: {}", service_id, inputs.size());
                std::optional<host_service_accumulate_t<CFG>> host_service{};
                // JAM (B.9): bold psi_a
                auto inv_res = machine::invoke(
                    static_cast<buffer>(*code), 5U, gas_limit, arg_enc.bytes(),
                    [&](machine::machine_t &m) {
                        host_service.emplace(
                            host_service_params_base_t<CFG>{
                                .m=m,
                                .fetch={
                                    .nonce=&new_eta0,
                                    .inputs=&inputs
                                }
                            },
                            host_service_params_ext_t<CFG>{
                                .services=ctx_ok.state.services,
                                .service_id=service_id,
                                .slot=slot,
                            },
                            ctx_ok,
                            ctx_err
                        );
                    },
                    [&](const machine::register_val_t id) -> machine::host_call_res_t {
                        if (!host_service) [[unlikely]]
                            return machine::exit_panic_t{};
                        return host_service->call(id);
                    },
                    CFG::WC_max_service_code_size, info->code_hash
                );
                return accumulate_delta_one_combine(service_id, inv_res.gas_used, std::move(inv_res.result), std::move(ctx_ok), std::move(ctx_err));
            }
        }
        // B.9
        return {std::move(ctx_err), gas_t{0}};
    }

    // (12.19)
    template<typename CFG>
    void delta_star_result_t<CFG>::consume_from(const service_id_t service_id, accumulate_result_t<CFG> &&o,
        const set_t<service_id_t> &ejected_ids) {
        // (12.19): merge n_s over initial accounts and apply m_s's staged deletions.
        // Deletion wins over the recipient's own account, including incoming transfer credit.
        // Keep the ejector's deletion writes so the result is independent of merge order.
        const bool discard_self = ejected_ids.contains(service_id);
        if (discard_self || !o.updated_foreign_ids.empty()) [[unlikely]] {
            state.services.consume_from(std::move(o.state.services), [&](const service_id_t id) {
                return !o.updated_foreign_ids.contains(id) && !(discard_self && id == service_id);
            });
        } else {
            state.services.consume_from(std::move(o.state.services));
        }
        transfers.insert(transfers.end(), o.transfers.begin(), o.transfers.end()); // bold t_prime
        if (o.commitment) // bold b; invocations arrive in ascending service-ID order.
            commitments.emplace(service_id, std::move(*o.commitment)); // b-bold
        gas_used.emplace(service_id, o.gas); // u-bold
    }

    // Reject competing foreign contributions and creations overlapping a service's own account.
    // Ejections may overlap the target's own account; the merge gives deletion precedence.
    template<typename CFG>
    static service_result_map_t<CFG> accumulate_check_conflicts(const set_t<service_id_t> &ids, service_results_par_t<CFG> &&results)
    {
        if (ids.size() != results.size()) [[unlikely]]
            throw error{"internal error: accumulate_check_conflicts results size mismatch: {} != {}", ids.size(), results.size()};
        service_result_map_t<CFG> res{};
        for (auto id_it = ids.begin(); id_it != ids.end(); ++id_it) {
            const auto idx = numeric_cast<size_t>(id_it - ids.begin());
            const auto service_id = *id_it;
            auto &&r = results[idx];
            if (!r) [[unlikely]]
                throw error("internal error: all service results must be known before the conflicts check can begin!");
            const auto [it, created] = res.try_emplace(service_id, std::move(*r));
            if (!created) [[unlikely]]
                throw error{"internal error: an unexpected duplicate service: {}", service_id};
        }
        {
            std::map<service_id_t, service_id_t> foreign_contributors{};
            for (const auto &[active_id, service_res]: res) {
                const auto check = [&](const service_id_t affected_id) {
                    const auto [it, created] = foreign_contributors.try_emplace(affected_id, active_id);
                    if (!created && it->second != active_id) [[unlikely]]
                        throw err_accumulate_conflict_t{};
                };
                for (const auto id: service_res.new_ids) {
                    if (const auto self_it = res.find(id); self_it != res.end() && self_it->second.state.services.contains(id)) [[unlikely]]
                        throw err_accumulate_conflict_t{};
                    check(id);
                }
                for (const auto id: service_res.ejected_ids)
                    check(id);
            }
        }
        return res;
    }

    // (12.19)
    template<typename CFG>
    delta_star_result_t<CFG> state_t<CFG>::accumulate_delta_star(
        mutable_state_t<CFG> init_state,
        const time_slot_t<CFG> &blk_slot,
        const entropy_t &new_eta0,
        const std::span<const work_report_t<CFG>> &reports,
        const deferred_transfers_span_t<CFG> &transfers,
        const free_services_t *free_services)
    {
        set_t<service_id_t> service_ids{}; // s-bold - the set of all to-be-accumulated services
        {
            service_ids.reserve(reports.size() * CFG::I_max_work_items + transfers.size()
                + (free_services ? free_services->size() : size_t{0}));
            for (const auto &w: reports) {
                for (const auto &r: w.results) {
                    service_ids.emplace(r.service_id);
                }
            }
            if (free_services) {
                for (const auto &fs_id: *free_services | std::ranges::views::keys)
                    service_ids.emplace(fs_id);
            }
            for (const auto &t: transfers)
                service_ids.emplace(t.destination);
        }
        delta_star_result_t<CFG> res{std::move(init_state)};
        // keep a copy of the initial chi for the further processing needs
        const auto chi_base = res.state.chi.fork();
        const auto &init_chi = chi_base.get();

        // This loop is intended for concurrent execution.
        service_results_par_t<CFG> service_res_par{};
        service_res_par.resize(service_ids.size());
        for (auto it = service_ids.begin(); it != service_ids.end(); ++it) {
            const auto service_id = *it;
            const auto idx = numeric_cast<size_t>(it - service_ids.begin());
            auto service_result = accumulate_delta_one(
                res.state.fork(chi_base), blk_slot, new_eta0, service_id,
                reports, transfers, free_services
            );
            service_res_par[idx].emplace(std::move(service_result));
        }
        auto service_res = accumulate_check_conflicts(service_ids, std::move(service_res_par));

        // (12.19): apply privilege, iota and phi updates with direct access to each named service's post-state
        // returns the post-state chi for service s, falling back to init_chi if s was not accumulated
        const auto post_chi = [&](service_id_t s) -> const privileges_t<CFG> & {
            if (const auto it = service_res.find(s); it != service_res.end())
                return it->second.state.chi.get();
            return init_chi;
        };
        const auto &m_chi = post_chi(init_chi.bless); // m-prime
        // m', z' — from bless service only
        if (const auto m_it = service_res.find(init_chi.bless); m_it != service_res.end() && m_it->second.state.chi.updated()) {
            auto &new_chi = res.state.chi.update();
            new_chi.bless = m_chi.bless;
            new_chi.always_acc = m_chi.always_acc;
        }
        // a'
        for (size_t ci = 0; ci < init_chi.assign.size(); ++ci) {
            if (const auto new_a = accumulate_capital_r(init_chi.assign[ci], m_chi.assign[ci], post_chi(init_chi.assign[ci]).assign[ci]);
                    res.state.chi.get().assign[ci] != new_a)
                res.state.chi.update().assign[ci] = new_a;
        }
        // v'
        if (const auto new_v = accumulate_capital_r(init_chi.designate, m_chi.designate, post_chi(init_chi.designate).designate);
                res.state.chi.get().designate != new_v)
            res.state.chi.update().designate = new_v;
        // r'
        if (const auto new_r = accumulate_capital_r(init_chi.registrar, m_chi.registrar, post_chi(init_chi.registrar).registrar);
                res.state.chi.get().registrar != new_r)
            res.state.chi.update().registrar = new_r;
        // i' — designate service controls iota
        if (const auto d_it = service_res.find(init_chi.designate); d_it != service_res.end())
            if (d_it->second.state.iota)
                res.state.iota = std::move(d_it->second.state.iota);
        // q' — per-core assigner services control auth queues
        for (size_t ci = 0; ci < init_chi.assign.size(); ++ci)
            if (const auto a_it = service_res.find(init_chi.assign[ci]); a_it != service_res.end())
                if (const auto phi_it = a_it->second.state.phi.find(ci); phi_it != a_it->second.state.phi.end())
                    res.state.phi[ci] = std::move(phi_it->second);

        // Use the selected post-states' deletions, local to this round. An eject-then-recreate
        // within one invocation is classified as a foreign update, not a deletion.
        set_t<service_id_t> ejected_ids{};
        for (const auto &[s_id, s_res]: service_res)
            ejected_ids.insert(s_res.ejected_ids.begin(), s_res.ejected_ids.end());
        for (auto &&[s_id, s_res]: service_res)
            res.consume_from(s_id, std::move(s_res), ejected_ids);

        // integrate preimages only after the final service state is ready
        for (auto &&[s_id, s_res]: service_res)
            res.state.consume_provisions(blk_slot, std::move(s_res.provisions));
        return res;
    }

    // (12.16)
    template<typename CFG>
    void delta_plus_result_t<CFG>::consume_from(delta_star_result_t<CFG> &&o) {
        state = std::move(o.state);
        commitments.merge_unique(o.commitments);
        for (auto &&[s_id, s_gas]: o.gas_used) {
            gas_used[s_id] += s_gas;
        }
        transfers.insert_range(transfers.end(), std::move(o.transfers));
    }

    // (12.18)
    template<typename CFG>
    delta_plus_result_t<CFG> state_t<CFG>::accumulate_delta_plus(
        gas_t gas_limit, std::span<const work_report_t<CFG>> reports,
        const accounts_t<CFG> &prev_delta, const privileges_t<CFG> &prev_chi,
        const time_slot_t<CFG> &blk_slot, const entropy_t &new_eta0
    ) {
        const free_services_t *free_services = &prev_chi.always_acc; // f-bold, nullptr implies an empty set
        deferred_transfers_span_t<CFG> transfers{}; // t-bold
        delta_plus_result_t<CFG> res{{prev_delta, prev_chi}}; // e-bold
        for (;;) {
            size_t num_reports = 0; // i
            {
                gas_t adjusted_gas_limit = gas_limit;
                for (const auto &t: transfers) {
                    if (t.gas_limit > adjusted_gas_limit) [[unlikely]]
                        throw error{"accumulate_delta_plus: insufficient gas for pending transfers: {}", gas_limit};
                    adjusted_gas_limit -= t.gas_limit;
                }

                if (free_services) {
                    for (const auto &[id, gas]: *free_services) {
                        if (gas > adjusted_gas_limit) [[unlikely]]
                            throw error{"accumulate_delta_plus: insufficient gas for free services: {}", gas_limit};
                        adjusted_gas_limit -= gas;
                    }
                }

                gas_t report_gas_limit = 0;
                for (const auto &r: reports) {
                    for (const auto &rr: r.results)
                        report_gas_limit += rr.accumulate_gas;
                    if (report_gas_limit > adjusted_gas_limit)
                        break;
                    ++num_reports;
                }
            }
            if (num_reports + transfers.size() + (free_services ? free_services->size() : size_t{0}) == size_t{0})
                break;
            auto star_res = accumulate_delta_star(
                std::move(res.state), blk_slot, new_eta0,
                reports.subspan(0U, num_reports),
                transfers, free_services);
            // increase the gas_limit for the subsequent delta_plus iteration by the gas_limit of new transfers from the current iteration
            for (const auto &t: star_res.transfers)
                gas_limit += t.gas_limit;
            for (const auto &[s_id, gas_used]: star_res.gas_used) {
                if (gas_limit < gas_used) [[unlikely]]
                    throw error("PVM implementation error: the actually consumed gas is above the limit!");
                gas_limit -= gas_used;
            }
            // copy
            const auto num_transfers = star_res.transfers.size();
            res.consume_from(std::move(star_res));
            transfers = deferred_transfers_span_t<CFG>{res.transfers.end() - num_transfers, res.transfers.end()};
            res.num_accumulated += num_reports;
            reports = reports.subspan(num_reports);
            free_services = nullptr;
        }
        return res;
    }

    template<typename CFG>
    accumulate_output_t<CFG> state_t<CFG>::accumulate(
        services_statistics_t &new_pi_services, ready_queue_t<CFG> &omega, accumulated_queue_t<CFG> &ksi,
        const entropy_t &new_eta0, const accounts_t<CFG> &prev_delta,
        const time_slot_t<CFG> &prev_tau, const privileges_t<CFG> &prev_chi,
        const time_slot_t<CFG> &blk_slot, const work_reports_t<CFG> &reports)
    {
        // (12.2)
        set_t<work_package_hash_t> known_reports{};
        const auto ksi_sz = std::ranges::fold_left(ksi, 0UZ, [](auto sum, const auto& v) { return sum + v.size(); });
        known_reports.reserve(ksi_sz);
        for (const auto &er: ksi) {
            known_reports.insert_unique(er.begin(), er.end());
        }

        work_reports_t<CFG> accumulatable{}; // (12.4) R!, later becomes (12.11) R*
        ready_queue_item_t<CFG> queued{}; // (12.5) RQ
        queued.reserve(reports.size());

        for (const auto &r: reports) {
            if (r.context.prerequisites.empty() && r.segment_root_lookup.empty()) {
                accumulatable.emplace_back(r);
            } else {
                // (12.6) D(r): prerequisites union the work-package keys of the segment-root lookup.
                report_deps_t deps{};
                for (const auto &h: r.context.prerequisites)
                    deps.emplace_hint(deps.end(), h);
                for (const auto &[work_package_hash, segment_tree_root]: r.segment_root_lookup)
                    deps.emplace_hint(deps.end(), work_package_hash);
                queued.emplace_back(r, std::move(deps));
            }
        }
        accumulate_edit_queue(queued, known_reports);

        // (12.10)
        const auto m = blk_slot.epoch_slot();
        {
            // P(R!)
            set_t<work_package_hash_t> immediate_hashes{};
            immediate_hashes.reserve(accumulatable.size());
            for (const auto &r: accumulatable)
                immediate_hashes.emplace(r.package_spec.hash);

            // (12.12) q = E(omega[m:] ++ omega[:m] ++ RQ, P(R!)); Q may consume this copy.
            ready_queue_item_t<CFG> all_queued{};
            for (size_t i = 0; i < omega.size(); ++i) {
                const auto &omega_i = omega[(m + i) % omega.size()];
                all_queued.reserve(all_queued.size() + omega_i.size());
                all_queued.insert(all_queued.end(), omega_i.begin(), omega_i.end());
            }
            all_queued.insert(all_queued.end(), queued.begin(), queued.end());
            accumulate_edit_queue(all_queued, immediate_hashes);
            accumulatable.append_range(accumulate_queue_ready(all_queued) | std::views::as_rvalue);
        }

        // (12.25-pre)
        gas_t gas_limit = CFG::GA_max_accumulate_gas * CFG::C_core_count;
        for (const auto &[fs_id, fs_gas]: prev_chi.always_acc)
            gas_limit += fs_gas;
        gas_limit = std::max(gas_limit, CFG::GT_max_total_accumulation_gas);

        // (12.25)
        auto plus_res = accumulate_delta_plus(gas_limit, accumulatable, prev_delta, prev_chi, blk_slot, new_eta0);

        // (12.28)
        std::set<service_id_t> service_acc_reports{};
        for (const auto &wr: std::span{accumulatable.begin(), accumulatable.begin() + plus_res.num_accumulated}) {
            for (const auto &r: wr.results) {
                service_acc_reports.emplace(r.service_id);
                auto &s_stats = new_pi_services[r.service_id];
                ++s_stats.accumulate_count;
            }
        }

        for (const auto &t: plus_res.transfers) {
            auto &s_stats = new_pi_services[t.destination];
            ++s_stats.accumulate_transfer_count;
        }

        for (const auto &[s_id, gas_used]: plus_res.gas_used) {
            if (gas_used) {
                auto &s_stats = new_pi_services[s_id];
                s_stats.accumulate_gas_used += gas_used;
            }
        }

        for (const auto &[s_id, s_stats]: new_pi_services) {
            if (static_cast<int>(s_stats.accumulate_count > 0)
                    | static_cast<int>(s_stats.accumulate_transfer_count > 0)
                    | static_cast<int>(s_stats.accumulate_gas_used > 0)) {
                if (auto info = plus_res.state.services.info_get(s_id); info) {
                    info->last_accumulation_slot = blk_slot;
                    plus_res.state.services.info_set(s_id, std::move(*info));
                }
            }
        }

        // (12.33)
        for (size_t i = 0; i < ksi.size() - 1; ++i)
            ksi[i] = std::move(ksi[i + 1]);
        // (12.32)
        ksi.back() = accumulatable
            | std::views::take(plus_res.num_accumulated)
            | std::views::transform([](const auto& wr) -> const auto& { return wr.package_spec.hash; })
            | std::ranges::to<accumulated_queue_item_t>();

        // The actually accumulated report set is a subset of reports ready for accumulation due to the gas limit.
        // Therefore, omega must be updated using the list of the actually accumulated reports.

        // (12.34)
        const auto time_step = blk_slot.slot() - prev_tau.slot();
        for (size_t i = 0; i < omega.size(); ++i) {
            const auto nu_i = (m + omega.size() - i) % omega.size();
            if (i == 0) {
                omega[nu_i] = std::move(queued);
            } else if (i < time_step) {
                omega[nu_i].clear();
            }
            accumulate_edit_queue(omega[nu_i], ksi.back());
        }

        logger::trace("accumulate commitments: {}", plus_res.commitments);

        // (12.27) + more
        return accumulate_output_t<CFG>{
            .delta = std::move(plus_res.state.services),
            .phi = std::move(plus_res.state.phi),
            .iota = std::move(plus_res.state.iota),
            .chi = plus_res.state.chi.consume(),
            .theta = std::move(plus_res.commitments)
        };
    }

    template<typename CFG>
    is_authorized_res_t state_t<CFG>::is_authorized(const work_package_t<CFG> &p, const core_index_t c, const accounts_t<CFG> &services)
    {
        p.validate_limits();
        const auto code = services.historical_lookup(p.auth_code_host, p.context.lookup_anchor_slot, p.auth_code_hash);
        if (!code) [[unlikely]]
            return {work_result_bad_code_t{}};
        if (code->size() > CFG::WA_max_is_authorized_code_size) [[unlikely]]
            return {work_result_bad_code_t{}};
        const encoder args{c};
        account_updates_t<CFG> accs{services};
        std::optional<host_service_is_authorized_t<CFG>> host_service{};
        auto res = machine::invoke(
            *code, 0U, CFG::GI_max_is_authorized_gas, args.bytes(),
            [&](machine::machine_t &m) {
                host_service.emplace(
                    host_service_params_base_t<CFG>{
                        .m=m,
                        .fetch={
                            .package=&p
                        }
                    }
                );
            },
            [&](const machine::register_val_t id) -> machine::host_call_res_t {
                if (!host_service) [[unlikely]]
                    return machine::exit_panic_t{};
                return host_service->call(id);
            },
            CFG::WA_max_is_authorized_code_size, p.auth_code_hash
        );
        return std::visit([&](auto &&r) -> is_authorized_res_t {
            using T = std::decay_t<decltype(r)>;
            if constexpr (std::is_same_v<T, uint8_vector>) {
                return {work_result_ok_t{std::move(r)}, res.gas_used};
            } else if constexpr (std::is_same_v<T, machine::exit_out_of_gas_t>) {
                return {work_result_out_of_gas_t{}, res.gas_used};
            } else {
                return {work_result_panic_t{}, res.gas_used};
            }
        }, std::move(res.result));
    }

    template <typename CFG>
    refine_res_t<CFG> state_t<CFG>::refine(const core_index_t c, const uint16_t i,
         const work_package_t<CFG> &p, const byte_sequence_t &r, const sequence_t<segments_t<CFG>> &all_imports,
         const uint16_t export_offset, const accounts_t<CFG> &services)
    {
        p.validate_limits();
        const auto &w = p.items.at(i);
        const auto info = services.info_get(w.service);
        if (!info) [[unlikely]]
            return {work_result_bad_code_t{}};
        const auto code = services.historical_lookup(w.service, p.context.lookup_anchor_slot, w.code_hash);
        if (!code) [[unlikely]]
            return {work_result_bad_code_t{}};
        if (code->size() > CFG::WC_max_service_code_size) [[unlikely]]
            return {work_result_bad_code_t{}};
        encoder args{};
        args.uint_varlen(c);
        args.uint_varlen(i);
        args.uint_varlen(w.service);
        args.process(w.payload);
        args.process(crypto::blake2b::digest<opaque_hash_t>(encoder{p}.bytes()));
        account_updates_t<CFG> accs{services};
        std::optional<host_service_refine_t<CFG>> host_service{};
        static opaque_hash_t h0{};
        segments_t<CFG> exports{};
        auto res = machine::invoke(
            *code, 0U, w.refine_gas_limit, args.bytes(),
            [&](machine::machine_t &m) {
                host_service.emplace(
                    host_service_params_base_t<CFG>{
                        .m=m,
                        .fetch={
                            .package=&p,
                            .nonce=&h0,
                            .auth_output=&r,
                            .refined_item_index=&i,
                            .imports=&all_imports
                        }
                    },
                    host_service_params_ext_t<CFG>{
                        .services=accs,
                        .service_id=p.auth_code_host,
                        .slot=p.context.lookup_anchor_slot,
                    },
                    export_offset
                );
            },
            [&](const machine::register_val_t id) -> machine::host_call_res_t {
                if (!host_service) [[unlikely]]
                    return machine::exit_panic_t{};
                return host_service->call(id);
            },
            CFG::WC_max_service_code_size, w.code_hash
        );
        return std::visit([&](auto &&r) -> refine_res_t<CFG> {
            using T = std::decay_t<decltype(r)>;
            if constexpr (std::is_same_v<T, uint8_vector>) {
                return {work_result_ok_t{std::move(r)}, std::move(exports), res.gas_used};
            } else if constexpr (std::is_same_v<T, machine::exit_out_of_gas_t>) {
                return {work_result_out_of_gas_t{}, {}, res.gas_used};
            } else {
                return {work_result_panic_t{}, {}, res.gas_used};
            }
        }, std::move(res.result));
    }

    // (14.13)
    template <typename CFG>
    compute_work_report_res_t<CFG> state_t<CFG>::compute_work_report(const work_package_t<CFG> &p, const core_index_t c,
        segment_root_lookup_t l, const validator_set_size_t<CFG> v, const accounts_t<CFG> &services)
    {
        auto auth = is_authorized(p, c, services);
        if (!std::holds_alternative<work_result_ok_t>(auth.result)) [[unlikely]]
            throw error{"is_authorized failed: {}", auth.result};
        auto &t = std::get<work_result_ok_t>(auth.result).data;
        if (t.size() > CFG::WR_max_blobs_size) [[unlikely]]
            throw error{"is_authorized result too big: {}", t.size()};
        boost::container::flat_set<opaque_hash_t> my_l{};
        for (const auto &wi: p.items) {
            for (const auto &i: wi.import_segments) {
                if (i.has_work_package_hash())
                    my_l.emplace_hint(my_l.end(), i.tree_root);
            }
        }
        {
            if (my_l.size() != l.size()) [[unlikely]]
                throw error{"segment_root lookup dictionary is incorrect!"};
            auto my_it = my_l.begin();
            for (auto l_it = l.begin(); l_it != l.end(); ++l_it, ++my_it) {
                if (l_it->first != *my_it) [[unlikely]]
                throw error{"segment_root lookup dictionary is incorrect!"};
            }
        }
        work_report_t<CFG> res{
            .package_spec=work_package_spec_t::from_package(p),
            .context=p.context,
            .core_index=c,
            .authorizer_hash=p.auth_code_hash,
            .auth_gas_used=auth.gas_used,
            .auth_output=std::move(t),
            .segment_root_lookup=std::move(l)
        };
        sequence_t<segments_t<CFG>> all_imports{};
        segments_t<CFG> exports{};
        uint16_t export_offset = 0;
        size_t output_size = t.size();
        auto checked_refine = [&](const uint16_t i, const work_item_t &wi) -> refine_res_t<CFG> {
            auto ref = refine(c, i, p, res.auth_output, all_imports, export_offset, services);
            if (std::holds_alternative<work_result_ok_t>(ref.result)) {
                const auto &r = std::get<work_result_ok_t>(ref.result).data;
                if (std::numeric_limits<decltype(output_size)>::max() - output_size < r.size()) [[unlikely]]
                    return refine_res_t<CFG>::bad(work_result_oversize_t{}, ref.gas_used, wi.export_count);
                output_size += std::get<work_result_ok_t>(ref.result).data.size();
                if (output_size > CFG::WR_max_blobs_size) [[unlikely]]
                    return refine_res_t<CFG>::bad(work_result_oversize_t{}, ref.gas_used, wi.export_count);
            }
            if (ref.exports.size() != wi.export_count) [[unlikely]]
                return refine_res_t<CFG>::bad(work_result_bad_exports_t{}, ref.gas_used, wi.export_count);
            if (!std::holds_alternative<work_result_ok_t>(ref.result))
                return refine_res_t<CFG>::bad(std::move(ref.result), ref.gas_used, wi.export_count);
            return ref;
        };
        for (const auto &[i, wi]: p.items | std::views::enumerate) {
            auto ref = checked_refine(i, wi);
            export_offset += wi.export_count;
            res.results.emplace_back(wi, std::move(ref.result), ref.gas_used);
            exports.insert_range(exports.end(), std::move(ref.exports));
        }
        return {std::move(res), std::move(exports)};
    }

    template <typename CFG>
    void state_t<CFG>::tau_prime(time_slot_t<CFG> &tau, const time_slot_t<CFG> &blk_slot)
    {
        if (blk_slot <= tau) [[unlikely]]
            throw err_bad_slot_t{};
        // Comparison against wall clock time is disabled during fuzzing as per: https://github.com/davxy/jam-conformance/discussions/64
        /*if (blk_slot > time_slot_t<CFG>::current()) [[unlikely]]
            throw err_future_slot_t{};*/
        // JAM (6.1)
        tau = blk_slot;
    }

    template<typename ERR, typename S, typename V>
    static void add_bounded(S &sum, const V val,
        const std::type_identity_t<S> limit = std::numeric_limits<S>::max()) {
        static_assert(std::is_unsigned_v<S>);
        if (sum > limit || val > limit - sum) [[unlikely]]
            throw ERR{};
        sum += val;
    }

    template<typename CFG>
    reports_output_data_t state_t<CFG>::update_reports(
        availability_assignments_t<CFG> &new_rho,
        cores_statistics_t<CFG> &new_pi_cores,
        services_statistics_t &new_pi_services,
        const blocks_history_t<CFG> &new_beta,
        const entropy_buffer_t &new_eta, const ed25519_keys_set_t &new_psi,
        const validators_data_t<CFG> &new_kappa, const validators_data_t<CFG> &new_lambda,
        const ready_queue_t<CFG> &prev_omega, const accumulated_queue_t<CFG> &prev_ksi,
        const std::vector<work_package_hash_t> &prev_rho_packages, const auth_pools_t<CFG> &prev_alpha,
        const accounts_t<CFG> &prev_delta, ancestry_range_t<CFG> ancestry,
        const time_slot_t<CFG> &blk_slot, const guarantees_extrinsic_t<CFG> &guarantees)
    {
        reports_output_data_t res{};

        if (!guarantees.empty()) {
            std::unordered_set<opaque_hash_t> all_known_packages{};
            all_known_packages.reserve(CFG::C_core_count * CFG::E_epoch_length);
            std::unordered_set<opaque_hash_t> recent_known_packages{};
            recent_known_packages.reserve(CFG::C_core_count * CFG::H_max_blocks_history);
            std::set<std::pair<work_package_hash_t, exports_root_t>> known_exports{};
            for (const auto &blk: new_beta) {
                for (const auto &wr: blk.reported) {
                    recent_known_packages.emplace(wr.hash);
                    all_known_packages.emplace(wr.hash);
                    known_exports.emplace(wr.hash, wr.exports_root);
                }
            }

            // (11.36)
            for (const auto &w: prev_omega) {
                for (const auto &ws: w) {
                    all_known_packages.emplace(ws.report.package_spec.hash);
                }
            }

            // (11.37)
            all_known_packages.insert(prev_rho_packages.begin(), prev_rho_packages.end());

            // (11.38) Ksi term
            for (const auto &k: prev_ksi) {
                all_known_packages.insert(k.begin(), k.end());
            }

            std::set<opaque_hash_t> wp_hashes{};
            for (const auto &g: guarantees) {
                wp_hashes.emplace(g.report.package_spec.hash);
                known_exports.emplace(g.report.package_spec.hash, g.report.package_spec.exports_root);
            }

            std::optional<core_index_t> prev_core{};

            const auto new_core_count = new_kappa.size() / CFG::validator_factor;
            for (const auto &g: guarantees) {
                if (g.report.results.empty()) [[unlikely]]
                    throw err_missing_work_results_t{};

                // JAM Paper (11.33)
                const auto blk_it = std::find_if(new_beta.begin(), new_beta.end(), [&g](const auto &blk) {
                    return blk.header_hash == g.report.context.anchor;
                });
                if (blk_it == new_beta.end()) [[unlikely]]
                    throw err_anchor_not_recent_t{};
                if (blk_it->state_root != g.report.context.state_root) [[unlikely]]
                    throw err_bad_state_root_t{};
                if (blk_it->beefy_root != g.report.context.beefy_root) [[unlikely]]
                    throw err_bad_beefy_mmr_root_t{};
                if (blk_it->slot != g.report.context.anchor_slot)
                    throw err_bad_anchor_slot_t{};
                if (g.report.core_index >= new_core_count) [[unlikely]]
                    throw err_bad_core_index_t{};
                if (g.report.core_index >= new_rho.size()) [[unlikely]]
                    throw err_bad_core_index_t{};
                // (11.24)
                if (prev_core && *prev_core >= g.report.core_index) [[unlikely]]
                    throw err_out_of_order_guarantee_t{};
                // JAM (11.3)
                if (g.report.segment_root_lookup.size() + g.report.context.prerequisites.size() > CFG::J_max_report_dependencies) [[unlikely]]
                    throw err_too_many_dependencies_t{};
                prev_core = g.report.core_index;
                if (g.slot > blk_slot) [[unlikely]]
                    throw err_future_report_slot_t{};
                {
                    static_assert(CFG::E_epoch_length % CFG::R_core_assignment_rotation_period == 0);
                    const auto current_rotation = blk_slot.slot() / CFG::R_core_assignment_rotation_period;
                    const auto report_rotation = g.slot.slot() / CFG::R_core_assignment_rotation_period;
                    // The line below checks for non-validity of "R*(floor(tau'/R) - 1) <= g.slot" in a way preventing underflows
                    if (current_rotation - report_rotation >= 2) [[unlikely]]
                        throw err_report_epoch_before_last_t{};
                }

                // JAM Paper (11.34)
                if (g.report.context.lookup_anchor_slot.slot() + CFG::L_max_lookup_anchor_age < blk_slot) [[unlikely]]
                    throw err_lookup_anchor_not_recent_t{};

                // JAM Paper (11.35)
                const auto &ctx = g.report.context;
                const auto lblk_it = std::find_if(new_beta.begin(), new_beta.end(), [&ctx](const auto &blk) {
                    return blk.header_hash == ctx.lookup_anchor;
                });
                if (lblk_it != new_beta.end()) {
                    if (lblk_it->slot != ctx.lookup_anchor_slot || lblk_it->state_root != ctx.lookup_anchor_state_root) [[unlikely]]
                        throw err_lookup_anchor_invalid_t{};
                    // an empty registry is a special case to disabled checks, a normal ancestry always includes at least one node - the genesis block
                } else if (!ancestry.empty()) {
                    const auto a_it = std::lower_bound(ancestry.begin(), ancestry.end(), ctx.lookup_anchor_slot,
                        [](const auto &a, const auto &v) { return a.slot < v; });
                    if (a_it == ancestry.end() || a_it->slot != ctx.lookup_anchor_slot || a_it->header_hash != ctx.lookup_anchor) [[unlikely]]
                        throw err_lookup_anchor_invalid_t{};
                    if (a_it->state_root && *a_it->state_root != ctx.lookup_anchor_state_root) [[unlikely]]
                        throw err_lookup_anchor_invalid_t{};
                }

                if (all_known_packages.contains(g.report.package_spec.hash)) [[unlikely]]
                    throw err_duplicate_package_t{};

                if (g.report.package_spec.erasure_shards != new_kappa.size()) [[unlikely]]
                    throw err_bad_erasure_shards_t{};

                // JAM Paper (11.3)
                if (g.report.context.prerequisites.size() + g.report.segment_root_lookup.size() > CFG::J_max_report_dependencies) [[unlikely]]
                    throw err_too_many_dependencies_t{};

                // circular dependencies are allowed
                for (const auto &pr: g.report.context.prerequisites) {
                    if (!recent_known_packages.contains(pr) && !wp_hashes.contains(pr)) [[unlikely]]
                        throw err_dependency_missing_t{};
                }

                for (const auto &[work_package_hash, segment_tree_root]: g.report.segment_root_lookup) {
                    if (!known_exports.contains({work_package_hash, segment_tree_root})) [[unlikely]]
                        throw err_segment_root_lookup_invalid_t{};
                }

                // JAM Paper: (11.29)
                {
                    if (new_rho[g.report.core_index])
                        throw err_core_engaged_t{};
                    const auto &auth_pool = prev_alpha[g.report.core_index];
                    const auto auth_it = std::find(auth_pool.begin(), auth_pool.end(), g.report.authorizer_hash);
                    if (auth_it == auth_pool.end()) [[unlikely]]
                        throw err_core_unauthorized_t{};
                }

                new_rho[g.report.core_index].emplace(g, blk_slot);
                res.reported.emplace_back(g.report.package_spec.hash, g.report.package_spec.exports_root);

                const auto guarantors = _guarantors(new_eta, new_kappa, new_lambda, new_psi, g.slot, blk_slot);
                std::optional<validator_index_t> prev_validator {};
                for (const auto &s: g.signatures) {
                    if (s.validator_index >= guarantors.validators.size()) [[unlikely]]
                        throw err_bad_validator_index_t{};

                    // JAM Paper (11.25)
                    if (prev_validator && *prev_validator >= s.validator_index) [[unlikely]]
                        throw err_not_sorted_or_unique_guarantors_t{};
                    prev_validator = s.validator_index;

                    if (guarantors.guarantors[s.validator_index] != g.report.core_index) [[unlikely]]
                        throw err_wrong_assignment_t{};

                    const auto &vk = guarantors.validators[s.validator_index].ed25519;
                    static const ed25519_public_t offender_vk{};
                    if (vk == offender_vk) [[unlikely]]
                        throw err_banned_validator_t{};

                    res.reporters.emplace(vk);
                }

                // (11.23)
                // No need to check for g.signatures.size() > validators per core
                // since core assignment check won't pass in that case
                if (g.signatures.size() < CFG::min_guarantors) [[unlikely]]
                    throw err_insufficient_guarantees_t{};

                size_t blobs_size = 0;
                add_bounded<err_work_report_too_big_t>(blobs_size, g.report.auth_output.size(), CFG::WR_max_blobs_size);
                gas_t total_accumulate_gas = 0;
                auto &core_stats = new_pi_cores[g.report.core_index];
                core_stats.bundle_size += g.report.package_spec.length;

                uint64_t total_exports = 0;
                uint64_t total_input_size = 0;
                uint64_t total_extrinsic_count = 0;
                uint64_t total_imports = 0;
                gas_t total_refine_gas = 0;
                for (const auto &r: g.report.results) {
                    if (std::holds_alternative<work_result_ok_t>(r.result)) {
                        add_bounded<err_work_report_too_big_t>(blobs_size,
                            std::get<work_result_ok_t>(r.result).data.size(), CFG::WR_max_blobs_size);
                    }
                    const auto s_info = prev_delta.info_get(r.service_id);
                    if (!s_info) [[unlikely]]
                        throw err_bad_service_id_t{};
                    if (s_info->code_hash != r.code_hash) [[unlikely]]
                        throw err_bad_code_hash_t{};

                    // JAM (11.30) part 1
                    if (r.accumulate_gas < s_info->min_item_gas) [[unlikely]]
                        throw err_service_item_gas_too_low_t{};
                    add_bounded<err_work_report_gas_too_high_t>(total_accumulate_gas, r.accumulate_gas, CFG::GA_max_accumulate_gas);
                    add_bounded<err_refine_load_too_high_t>(total_exports, r.refine_load.exports, CFG::WX_max_package_exports);
                    add_bounded<err_refine_load_too_high_t>(total_imports, r.refine_load.imports, CFG::WM_max_work_package_imports);
                    add_bounded<err_refine_load_too_high_t>(total_input_size, r.refine_load.extrinsic_size, CFG::WI_max_work_package_input_size);
                    add_bounded<err_refine_load_too_high_t>(total_input_size,
                        uint64_t{r.refine_load.imports} * CFG::WF_segment_footprint, CFG::WI_max_work_package_input_size);
                    add_bounded<err_refine_load_too_high_t>(total_extrinsic_count, r.refine_load.extrinsic_count, CFG::T_max_package_extrinsics);
                    add_bounded<err_refine_load_too_high_t>(total_refine_gas, r.refine_load.gas_used, CFG::GR_max_refine_gas);

                    core_stats.gas_used += r.refine_load.gas_used;
                    core_stats.imports += r.refine_load.imports;
                    core_stats.extrinsic_count += r.refine_load.extrinsic_count;
                    core_stats.extrinsic_size += r.refine_load.extrinsic_size;
                    core_stats.exports += r.refine_load.exports;

                    auto &service_stats = new_pi_services[r.service_id];
                    ++service_stats.refinement_count;
                    service_stats.refinement_gas_used += r.refine_load.gas_used;
                    service_stats.imports += r.refine_load.imports;
                    service_stats.exports += r.refine_load.exports;
                    service_stats.extrinsic_size += r.refine_load.extrinsic_size;
                    service_stats.extrinsic_count += r.refine_load.extrinsic_count;
                }
                if (g.report.package_spec.length > CFG::WB_max_work_package_bundle_size) [[unlikely]]
                    throw err_bundle_too_big_t{};
                if (g.report.auth_gas_used > CFG::GI_max_is_authorized_gas) [[unlikely]]
                    throw err_auth_gas_too_high_t{};
                if (total_exports != g.report.package_spec.exports_count) [[unlikely]]
                    throw err_bad_exports_count_t{};
            }
            // Jam Paper (11.32)
            if (guarantees.size() != wp_hashes.size()) [[unlikely]]
                throw err_duplicate_package_t{};
            std::sort(res.reported.begin(), res.reported.end());
        }
        return res;
    }

    template<typename CFG>
    offenders_mark_t state_t<CFG>::psi_prime(
        disputes_records_t &psi, availability_assignments_t<CFG> &new_rho,
        const validators_data_t<CFG> &prev_kappa, const validators_data_t<CFG> &prev_lambda,
        const time_slot_t<CFG> &prev_tau, const disputes_extrinsic_t<CFG> &disputes)
    {
        offenders_mark_t new_offenders{};
        if (!disputes.empty()) {
            new_offenders.reserve(disputes.culprits.size() + disputes.faults.size());
            // JAM (10.3)
            const auto cur_epoch = prev_tau.epoch();
            const work_report_hash_t *prev_report = nullptr;
            struct report_info_t {
                const validators_data_t<CFG> &validators;
                size_t oks = 0;
            };
            // bold_v (10.11)
            std::map<work_report_hash_t, report_info_t> report_info{};
            for (const auto &v: disputes.verdicts) {
                if (psi.known_report(v.report)) [[unlikely]]
                    throw err_already_judged_t{};
                if (prev_report && *prev_report >= v.report) [[unlikely]]
                    throw err_verdicts_not_sorted_unique_t{};
                prev_report = &v.report;
                const validator_index_t *prev_index = nullptr;
                if (static_cast<int>(v.age > cur_epoch) | static_cast<int>(v.age + 1U < v.age) | static_cast<int>(v.age + 1U < cur_epoch)) [[unlikely]]
                    throw err_bad_judgement_age_t{};
                const auto &validators = v.age == prev_tau.epoch() ? prev_kappa : prev_lambda;
                if (const auto super_majority = CFG::validator_super_majority(validators.size()); v.judgements.size() != super_majority)
                    throw err_bad_votes_count_t{};
                // uniqueness is checked already, so it's ok to rely on access to create a key-value pair
                auto [r_it, r_ok] = report_info.try_emplace(v.report, validators);
                for (const auto &j: v.judgements) {
                    if (prev_index && *prev_index >= j.index) [[unlikely]]
                        throw err_judgements_not_sorted_unique_t{};
                    if (j.index >= validators.size()) [[unlikely]]
                        throw err_bad_validator_index_t{};
                    prev_index = &j.index;
                    if (j.vote)
                        ++r_it->second.oks;
                }
                if (r_it->second.oks == CFG::validator_super_majority(validators.size())) {
                    const auto [it, ok] = psi.good.emplace(v.report);
                    if (!ok) [[unlikely]]
                        throw err_already_judged_t{};
                } else if (r_it->second.oks == 0U) {
                    const auto [it, ok] = psi.bad.emplace(v.report);
                    if (!ok) [[unlikely]]
                        throw err_already_judged_t{};
                } else if (r_it->second.oks == CFG::validator_wonky_count(validators.size())) {
                    const auto [it, ok] = psi.wonky.emplace(v.report);
                    if (!ok) [[unlikely]]
                        throw err_already_judged_t{};
                } else [[unlikely]] {
                    throw err_bad_vote_split_t{};
                }
            }

            // JAM (10.5)
            // culprits may contain previously unreported culprits referencing already judged reports

            std::map<work_report_hash_t, size_t> new_culprits{};
            const ed25519_public_t *prev_culprit_key = nullptr;
            for (const auto &c: disputes.culprits) {
                if (!psi.bad.contains(c.report)) [[unlikely]]
                    throw err_culprits_verdict_not_bad_t{};
                if (psi.offenders.contains(c.key)) [[unlikely]]
                    throw err_offender_already_reported_t{};
                if (!prev_kappa.ed25519_keys().contains(c.key) && !prev_lambda.ed25519_keys().contains(c.key)) [[unlikely]]
                    throw err_bad_guarantor_key_t{};
                if (prev_culprit_key && *prev_culprit_key >= c.key) [[unlikely]]
                    throw err_culprits_not_sorted_unique_t{};
                prev_culprit_key = &c.key;
                ++new_culprits[c.report];
                new_offenders.emplace_back(c.key);
            }

            // JAM (10.6)
            // faults may contain previously unreported faults referencing already judged reports
            std::set<work_report_hash_t> new_fault_reports{};
            const ed25519_public_t *prev_fault_key = nullptr;
            for (const auto &f: disputes.faults) {
                const auto &containing_set = f.vote ? psi.bad : psi.good;
                const auto &missing_set = f.vote ? psi.good : psi.bad;
                if (!containing_set.contains(f.report) || missing_set.contains(f.report)) [[unlikely]]
                    throw err_fault_verdict_wrong_t{};
                if (psi.offenders.contains(f.key)) [[unlikely]]
                    throw err_offender_already_reported_t{};
                if (!prev_kappa.ed25519_keys().contains(f.key) && !prev_lambda.ed25519_keys().contains(f.key)) [[unlikely]]
                    throw err_bad_auditor_key_t{};
                if (prev_fault_key && *prev_fault_key >= f.key) [[unlikely]]
                    throw err_faults_not_sorted_unique_t{};
                prev_fault_key = &f.key;
                new_fault_reports.emplace(f.report);
                new_offenders.emplace_back(f.key);
            }

            for (const auto &[report_hash, r_info]: report_info) {
                if (r_info.oks == CFG::validator_super_majority(r_info.validators.size())) {
                    if (!new_fault_reports.contains(report_hash)) [[unlikely]]
                        throw err_not_enough_faults_t{};
                } else if (r_info.oks == 0) {
                    // do nothing
                } else if (r_info.oks == CFG::validator_wonky_count(r_info.validators.size())) {
                    // do nothing
                } else [[unlikely]] {
                    throw err_bad_vote_split_t{};
                }
            }

            // JAM (10.15)
            for (auto &ra: new_rho) {
                if (ra) {
                    const encoder enc{ra->guarantee.report};
                    const auto report_hash = crypto::blake2b::digest<work_report_hash_t>(enc.bytes());
                    if (const auto r_it = report_info.find(report_hash); r_it != report_info.end() && r_it->second.oks < CFG::validator_super_majority(r_it->second.validators.size())) [[unlikely]]
                        ra.reset();
                }
            }

            // JAM (10.19)
            for (const auto &k: new_offenders) {
                // the fact that the offenders are new to this block have already been checked
                // the same can be in both culprits and faults so attempted to be inserted here twice
                psi.offenders.emplace_unique(k);
            }
        }

        return new_offenders;
    }

    template<typename CFG>
    void state_t<CFG>::beta_dagger(recent_blocks_t<CFG> &beta, const state_root_t &sr)
    {
        if (!beta.history.empty())
            beta.history.back().state_root = sr;
    }

    template<typename CFG>
    void state_t<CFG>::beta_prime(recent_blocks_t<CFG> &new_beta, const header_hash_t &hh,
        const opaque_hash_t &accumulation_result, const time_slot_t<CFG> &slot, const reported_work_seq_t<CFG> &wp)
    {
        new_beta.mmr.append(accumulation_result);
        if (new_beta.history.size() == new_beta.history.max_size) [[likely]]
            new_beta.history.erase(new_beta.history.begin());
        new_beta.history.emplace_back(block_info_t<CFG>{
            .header_hash=hh,
            .beefy_root=new_beta.mmr.root(),
            .slot=slot,
            .reported=wp
        });
    }

    // JAM (4.1): Kapital upsilon
    template<typename CFG>
    void state_t<CFG>::apply(const block_t<CFG> &blk, ancestry_range_t<CFG> ancestry)
    {
        const timer t_apply{"state_t::apply", logger::level::debug};
        try {
            const auto prepared_header_signatures = blk.header.prepare_signatures();
            const auto prev_tau = this->tau.unmodified();

            auto &new_tau = this->tau.update();
            state_t::tau_prime(new_tau, blk.header.slot);

            auto &new_pi = this->pi.update();
            new_pi.cores = {};
            new_pi.services = {};

            auto &new_beta = this->beta.update();
            beta_dagger(new_beta, blk.header.parent_state_root);
            auto &new_eta = this->eta.update();
            eta_prime(new_eta, prev_tau, blk.header.slot, prepared_header_signatures.entropy_output);

            // (4.11) -> psi_prime - additional deps: relies on kappa', lambda' and updates_rho
            // Preserve only the part of the previous rho needed by update_reports
            // before acquiring rho's in-place mutable reference.
            std::vector<work_package_hash_t> prev_rho_packages{};
            if (!blk.extrinsic.guarantees.empty())
                prev_rho_packages = this->rho.unmodified().package_hashes();
            auto &new_psi = this->psi.update();
            auto &new_rho = this->rho.update();
            const auto new_offenders = psi_prime(
                new_psi, new_rho,
                this->kappa.unmodified(), this->lambda.unmodified(),
                prev_tau, blk.extrinsic.disputes
            );
            if (new_offenders != blk.header.offenders_mark) [[unlikely]]
                throw err_bad_offenders_mark_t{};

            const typename decltype(this->lambda)::ptr_type prev_lambda_ptr{blk.header.slot.epoch() > prev_tau.epoch() ? this->lambda.unmodified_ptr() : nullptr};

            // (4.7) gamma_prime + (4.9) kappa_prime + (4.10) lambda_prime - deps match GP
            auto &new_gamma = this->gamma.update();
            auto &new_kappa = this->kappa.update();
            auto &new_lambda = this->lambda.update();
            {
                const auto safrole_res = update_safrole(
                    new_gamma, new_kappa, new_lambda,
                    new_eta, new_psi.offenders,
                    prev_tau, this->iota.unmodified(),
                    blk.header.slot, blk.extrinsic.tickets
                );
                if (safrole_res.epoch_mark != blk.header.epoch_mark) [[unlikely]]
                    throw error("supplied epoch_mark does not match the computed one!");
                if (safrole_res.tickets_mark != blk.header.tickets_mark) [[unlikely]]
                    throw error("supplied tickets_mark does not match the computed one!");
            }

            // (4.13) (4.14) (4.15) - extra deps:
            // - updates pi';
            // - uses: beta_dagger, eta', psi', kappa', lambda', alpha, delta
            const auto ready_reports = rho_dagger_2(
                new_rho, new_pi.cores,
                blk.header.slot.epoch() == prev_tau.epoch() ? new_kappa : new_lambda,
                new_kappa.size(),
                blk.header.slot, blk.header.parent, blk.extrinsic.assurances);

            // TODO: Run concurrently with the STF work.
            verify_all_signatures(blk, prev_tau,
                new_eta, new_gamma, new_kappa, new_lambda, new_psi,
                prev_lambda_ptr ? *prev_lambda_ptr : new_lambda,
                prepared_header_signatures);

            // JAM (4.12)
            const auto report_res = update_reports(
                new_rho, new_pi.cores, new_pi.services,
                new_beta.history,
                new_eta, new_psi.offenders,
                new_kappa, new_lambda,
                this->omega.unmodified(), this->ksi.unmodified(),
                prev_rho_packages, this->alpha.unmodified(),
                this->delta.unmodified(), ancestry,
                blk.header.slot, blk.extrinsic.guarantees
            );

            // (4.16) - extra deps: updates: pi.services
            timer t_accumulate{"state_t::update_reports::accumulate", logger::level::debug};
            auto &new_omega = this->omega.update();
            auto &new_ksi = this->ksi.update();
            auto accumulate_res = accumulate(
                new_pi.services, new_omega, new_ksi,
                new_eta[0], this->delta.unmodified(),
                prev_tau, this->chi.unmodified(),
                blk.header.slot, ready_reports
            );
            auto &new_delta = this->delta.update();
            new_delta.consume_from(std::move(accumulate_res.delta));
            const auto &new_phi = [&]() -> const auth_queues_t<CFG> & {
                if (accumulate_res.phi.empty())
                    return this->phi.unmodified();
                auto &updated_phi = this->phi.update();
                accumulate_res.phi.commit(updated_phi);
                return updated_phi;
            }();
            if (accumulate_res.iota)
                this->iota.set(std::move(accumulate_res.iota));
            if (accumulate_res.chi)
                this->chi.set(std::move(accumulate_res.chi));
            t_accumulate.stop_and_print();

            // (4.17) - can be run in parallel
            {
                reported_work_seq_t<CFG> reported_work{};
                reported_work.reserve(ready_reports.size());
                for (const auto &g: blk.extrinsic.guarantees) {
                    reported_work.emplace_hint(reported_work.end(), g.report.package_spec.hash, g.report.package_spec.exports_root);
                }
                state_t::beta_prime(new_beta, blk.header.hash(), accumulate_res.theta.root(), blk.header.slot, reported_work);
                this->theta.update() = std::move(accumulate_res.theta);
            }

            // (4.18) (12.37)
            provide_preimages(new_delta, new_pi.services, blk.header.slot, this->delta, blk.extrinsic.preimages);

            // (4.19)
            {
                auto cas = blk.extrinsic.guarantees | std::views::transform([](const auto &g) -> core_authorizer_t {
                    return {g.report.core_index, g.report.authorizer_hash};
                });
                auto &new_alpha = this->alpha.update();
                state_t::alpha_prime(new_alpha, blk.header.slot, std::move(cas), new_phi);
            }

            // (4.20)
            pi_prime(new_pi.current, new_pi.last, report_res,
                new_kappa, prev_tau, blk.header.slot, blk.header.author_index, blk.extrinsic);
        } catch (...) {
            this->rollback();
            throw;
        }
    }

    template<typename CFG>
    void state_t<CFG>::verify_assurance_signatures(const header_hash_t &parent, const validators_data_t<CFG> &validators, const assurances_extrinsic_t<CFG> &assurances) {
        static constexpr size_t msg_size = CFG::jam_available.size() + sizeof(opaque_hash_t);
        boost::container::static_vector<uint8_t, msg_size> msg{};
        for (const auto &a: assurances) {
            msg.clear();
            msg << CFG::jam_available;
            {
                encoder enc{};
                enc.process(parent);
                enc.process(a.bitfield);
                msg << crypto::blake2b::digest(enc.bytes());
            }
            const auto &vk = validators.at(a.validator_index).ed25519;
            if (!ed25519_consensus::zip215_verify(a.signature, buffer{msg.data(), msg.size()}, vk)) [[unlikely]]
                throw err_bad_signature_t{};
        }
    }

    template<typename CFG>
    void state_t<CFG>::verify_dispute_signatures(const time_slot_t<CFG> &prev_tau,
        const validators_data_t<CFG> &prev_kappa, const validators_data_t<CFG> &prev_lambda,
        const disputes_extrinsic_t<CFG> &disputes)
    {
        const auto cur_epoch = prev_tau.epoch();
        static constexpr size_t max_msg_size = sizeof(work_report_hash_t) + std::max(std::max(CFG::jam_guarantee.size(), CFG::jam_valid.size()), CFG::jam_invalid.size());
        boost::container::static_vector<uint8_t, max_msg_size> msg{};
        for (const auto &v: disputes.verdicts) {
            const auto & validators = v.age == cur_epoch ? prev_kappa : prev_lambda;
            for (const auto &j: v.judgements) {
                msg.clear();
                msg << static_cast<buffer>(j.vote ? CFG::jam_valid : CFG::jam_invalid) << v.report;
                if (!ed25519_consensus::zip215_verify(j.signature, buffer{msg.data(), msg.size()}, validators.at(j.index).ed25519)) [[unlikely]]
                    throw err_bad_signature_t{};
            }
        }
        for (const auto &c: disputes.culprits) {
            msg.clear();
            msg << CFG::jam_guarantee << c.report;
            if (!ed25519_consensus::zip215_verify(c.signature, buffer{msg.data(), msg.size()}, c.key)) [[unlikely]]
                throw err_bad_signature_t {};
        }
        for (const auto &f: disputes.faults) {
            msg.clear();
            const auto &verdict_prefix = f.vote ? CFG::jam_valid : CFG::jam_invalid;
            msg << static_cast<buffer>(verdict_prefix) << f.report;
            if (!ed25519_consensus::zip215_verify(f.signature, buffer{msg.data(), msg.size()}, f.key)) [[unlikely]]
                throw err_bad_signature_t{};
        }
    }

    template <typename CFG>
    void state_t<CFG>::verify_guarantee_signatures(const time_slot_t<CFG> &new_tau, const entropy_buffer_t &new_eta,
            const validators_data_t<CFG> &new_kappa, const validators_data_t<CFG> &new_lambda,
            const ed25519_keys_set_t &new_psi_o, const guarantees_extrinsic_t<CFG> &guarantees)
    {
        static constexpr size_t msg_size = CFG::jam_guarantee.size() + sizeof(opaque_hash_t);
        boost::container::static_vector<uint8_t, msg_size> msg{};
        for (const auto &g: guarantees) {
            const auto guarantors = _guarantors(new_eta, new_kappa, new_lambda, new_psi_o, g.slot, new_tau);
            msg.clear();
            msg << CFG::jam_guarantee;
            {
                encoder enc{g.report};
                msg << crypto::blake2b::digest(enc.bytes());
            }
            for (const auto &s: g.signatures) {
                const auto &vk = guarantors.validators.at(s.validator_index).ed25519;
                if (!ed25519_consensus::zip215_verify(s.signature, buffer{msg.data(), msg.size()}, vk)) [[unlikely]]
                    throw err_bad_signature_t{};
            }
        }
    }

    template <typename CFG>
    void state_t<CFG>::verify_ticket_signatures(const entropy_buffer_t &new_eta, const bandersnatch_ring_commitment_t &new_gamma_z, const tickets_extrinsic_t<CFG> &tickets) {
        static const uint8_vector aux{};
        static constexpr std::string_view input_prefix = CFG::jam_ticket_seal;
        static constexpr size_t input_size = input_prefix.size() + sizeof(entropy_t) + 1U;
        static constexpr size_t sig_size = sizeof(bandersnatch_ring_vrf_signature_t);
        static_assert(input_size == 48U);
        if (tickets.empty())
            return;
        ark_vrf_initializer_t::init();
        std::vector<uint8_t> sigs(tickets.size() * sig_size);
        std::vector<uint8_t> inputs(tickets.size() * input_size);
        std::array<uint8_t, input_size> input_base{};
        memcpy(input_base.data(), input_prefix.data(), input_prefix.size());
        memcpy(input_base.data() + input_prefix.size(), new_eta[2].data(), sizeof(entropy_t));
        for (size_t i = 0; i < tickets.size(); ++i) {
            const auto &t = tickets[i];
            memcpy(sigs.data() + i * sig_size, t.signature.data(), sig_size);
            auto inp = inputs.data() + i * input_size;
            memcpy(inp, input_base.data(), input_size);
            inp[input_size - 1U] = static_cast<uint8_t>(t.attempt);
        }
        if (ark_vrf::ring_vrf_verify_batch(CFG::V_validator_count_max, new_gamma_z, sigs, inputs, input_size, aux) != 0) [[unlikely]]
            throw err_bad_ticket_proof_t{};
    }


    template <typename CFG>
    void state_t<CFG>::verify_all_signatures(
        const block_t<CFG> &blk, const time_slot_t<CFG> &prev_tau,
        const entropy_buffer_t &new_eta, const safrole_state_t<CFG> &new_gamma,
        const validators_data_t<CFG> &new_kappa, const validators_data_t<CFG> &new_lambda,
        const disputes_records_t &prev_psi, const validators_data_t<CFG> &prev_lambda,
        const typename header_t<CFG>::prepared_signatures_t &prepared_header_signatures)
    {
        blk.header.verify_signatures(
            new_kappa.at(blk.header.author_index).bandersnatch,
            new_gamma.s, new_eta[3], prepared_header_signatures
        );
        blk.verify_extrinsic_hash();
        const auto &prev_kappa = blk.header.slot.epoch() == prev_tau.epoch() ? new_kappa : new_lambda;
        verify_assurance_signatures(blk.header.parent, prev_kappa, blk.extrinsic.assurances);
        verify_dispute_signatures(prev_tau, prev_kappa, prev_lambda, blk.extrinsic.disputes);
        verify_guarantee_signatures(blk.header.slot, new_eta, new_kappa, new_lambda, prev_psi.offenders, blk.extrinsic.guarantees);
        verify_ticket_signatures(new_eta, new_gamma.z, blk.extrinsic.tickets);
    }

    template <typename CFG>
    work_reports_t<CFG> state_t<CFG>::rho_dagger_2(availability_assignments_t<CFG> &new_rho, cores_statistics_t<CFG> &tmp_pi_cores,
        const validators_data_t<CFG> &prev_kappa, const size_t new_kappa_size,
        const time_slot_t<CFG> &slot, const header_hash_t &parent, const assurances_extrinsic_t<CFG> &assurances)
    {
        std::optional<validator_index_t> prev_validator{};
        for (const auto &a: assurances) {
            if (a.validator_index >= prev_kappa.size()) [[unlikely]]
                throw err_bad_validator_index_t{};
            // (11.11)
            if (a.anchor != parent) [[unlikely]]
                throw err_bad_attestation_parent_t{};
            // (11.12)
            if (prev_validator && a.validator_index <= *prev_validator) [[unlikely]]
                throw err_not_sorted_or_unique_assurers{};
            prev_validator = a.validator_index;
            for (size_t ci = 0; ci < CFG::C_core_count; ++ci) {
                if (a.bitfield.test(ci)) {
                    //(11.15)
                    if (!new_rho.at(ci)) [[unlikely]]
                        throw err_core_not_engaged_t{};
                    ++tmp_pi_cores[ci].popularity;
                }
            }
        }
        work_reports_t<CFG> res {};
        const bool clear_all = new_kappa_size != prev_kappa.size();
        for (size_t ci = 0; ci < CFG::C_core_count; ++ci) {
            if (new_rho[ci]) {
                // (11.16) - validator_super_majority = 2/3V + 1
                // For that reason the "strictly greater" in the spec is replaced with "greater or equal" below
                if (tmp_pi_cores[ci].popularity >= CFG::validator_super_majority(prev_kappa.size())) {
                    auto &report = new_rho[ci]->guarantee.report;
                    {
                        using da_load_t = decltype(core_activity_record_t{}.da_load)::base_type;
                        constexpr uint64_t max_da_segment_count = CFG::WX_max_package_exports + (CFG::WX_max_package_exports + 63ULL) / 64ULL;
                        constexpr uint64_t max_valid_da_load = CFG::WB_max_work_package_bundle_size + CFG::WG_segment_size * max_da_segment_count;
                        static_assert(max_da_segment_count * static_cast<uint64_t>(CFG::WG_segment_size) <= std::numeric_limits<da_load_t>::max());
                        static_assert(max_valid_da_load <= std::numeric_limits<da_load_t>::max());

                        const auto exports_count = numeric_cast<da_load_t>(report.package_spec.exports_count);
                        const auto da_segment_count = exports_count + (exports_count + 63U) / 64U;
                        const auto da_segment_size = numeric_cast<da_load_t>(CFG::WG_segment_size) * da_segment_count;
                        const auto da_load = report.package_spec.length + da_segment_size;
                        if (da_load < report.package_spec.length) [[unlikely]]
                            throw error("numeric overflow in da_load");
                        const auto prev_da_load = tmp_pi_cores[ci].da_load;
                        tmp_pi_cores[ci].da_load += da_load;
                        if (tmp_pi_cores[ci].da_load < prev_da_load) [[unlikely]]
                            throw error("numeric overflow in da_load");
                    }
                    res.emplace_back(std::move(report));
                    new_rho[ci].reset();
                } else if (slot >= new_rho[ci]->registered_slot.slot() + CFG::U_reported_work_timeout) {
                    new_rho[ci].reset();
                }
            }
            if (clear_all && new_rho[ci]) {
                new_rho[ci].reset();
            }
        }
        return res;
    }

    template<typename CFG>
    void state_t<CFG>::stage()
    {
        const timer t_stage{"state_t::stage", logger::level::debug};
        this->visit_staged([](auto &v){ v.stage(); });
    }

    template<typename CFG>
    void state_t<CFG>::accept() noexcept
    {
        const timer t_accept{"state_t::accept", logger::level::debug};
        this->visit_staged([](auto &v){ v.accept(); });
    }

    template<typename CFG>
    void state_t<CFG>::rollback() noexcept
    {
        const timer t_rollback{"state_t::rollback", logger::level::debug};
        reset_cache();
    }

    template<typename CFG>
    void state_t<CFG>::reset_cache() noexcept
    {
        this->visit_staged([](auto &v){ v.reset(); });
    }

    template<typename CFG>
    bool state_t<CFG>::operator==(const state_t &o) const noexcept
    {
        return dynamic_cast<triedb::db_t &>(*this->db).root() == dynamic_cast<triedb::db_t &>(*o.db).root();
    }

    template<typename CFG>
    state_t<CFG> &state_t<CFG>::operator=(const state_snapshot_t &st)
    {
        if (!this->db->empty()) [[unlikely]]
            throw error("a snapshot can be assigned only to an empty state!");
        for (const auto &[key, bytes]: st) {
            this->db->set(key, bytes);
        }
        reset_cache();
        return *this;
    }

    template<typename CFG>
    std::string state_t<CFG>::decode_val(const buffer key, const buffer val)
    {
        if (key.size() != sizeof(merkle::key_t)) [[unlikely]]
            throw error{"Invalid key size: {} bytes while expecting {}", key.size(), sizeof(merkle::key_t)};
        const auto key_info = state_dict_t::key_info(key);
        return std::visit([&](const auto &ki) {
            using T = std::decay_t<decltype(ki)>;
            if constexpr (std::is_same_v<T, key_service_info_t>) {
                const auto info = jam::from_bytes<service_info_t<CFG>>(val);
                return fmt::format("service {} info: {}", ki.service_id, info);
            } else if constexpr (std::is_same_v<T, key_service_data_t>) {
                if (val.size() <= 32)
                    return fmt::format("service {} data: #{}", ki.service_id, val);
                return fmt::format("service {} data: {} bytes", ki.service_id, val.size());
            } else if constexpr (std::is_same_v<T, key_state_var_t>) {
                switch (ki.id) {
                    case 1: return fmt::format("alpha: {}", jam::from_bytes<typename decltype(state_t::alpha)::element_type>(val));
                    case 2: return fmt::format("phi: {}", jam::from_bytes<typename decltype(state_t::phi)::element_type>(val));
                    case 3: return fmt::format("beta: {}", jam::from_bytes<typename decltype(state_t::beta)::element_type>(val));
                    case 4: return fmt::format("gamma: {}", jam::from_bytes<typename decltype(state_t::gamma)::element_type>(val));
                    case 5: return fmt::format("psi: {}", jam::from_bytes<typename decltype(state_t::psi)::element_type>(val));
                    case 6: return fmt::format("eta: {}", jam::from_bytes<typename decltype(state_t::eta)::element_type>(val));
                    case 7: return fmt::format("iota: {}", jam::from_bytes<typename decltype(state_t::iota)::element_type>(val));
                    case 8: return fmt::format("kappa: {}", jam::from_bytes<typename decltype(state_t::kappa)::element_type>(val));
                    case 9: return fmt::format("lambda: {}", jam::from_bytes<typename decltype(state_t::lambda)::element_type>(val));
                    case 10: return fmt::format("rho: {}", jam::from_bytes<typename decltype(state_t::rho)::element_type>(val));
                    case 11: return fmt::format("tau: {}", jam::from_bytes<typename decltype(state_t::tau)::element_type>(val));
                    case 12: return fmt::format("chi: {}", jam::from_bytes<typename decltype(state_t::chi)::element_type>(val));
                    case 13: return fmt::format("pi: {}", jam::from_bytes<typename decltype(state_t::pi)::element_type>(val));
                    case 14: return fmt::format("omega: {}", jam::from_bytes<typename decltype(state_t::omega)::element_type>(val));
                    case 15: return fmt::format("ksi: {}", jam::from_bytes<typename decltype(state_t::ksi)::element_type>(val));
                    case 16: return fmt::format("theta: {}", jam::from_bytes<typename decltype(state_t::theta)::element_type>(val));
                    [[unlikely]] default: return fmt::format("unknown state variable with id: {}", ki.id);
                }
            } else {
                return fmt::format("state key {} has unsupported type: {}", key, typeid(T).name());
            }
        }, key_info);
    }

    template struct state_t<config_prod>;
    template struct state_t<config_tiny>;
    template struct state_t<config_fuzz>;
}
