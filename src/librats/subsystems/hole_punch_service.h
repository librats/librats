#pragma once

/**
 * @file hole_punch_service.h
 * @brief Capability that lets a sibling module ask for a NAT hole punch by PeerId.
 *
 * Published by HolePunch via ServiceRegistry (see service_registry.h). A discovery
 * module knows *who* it failed to reach long before it knows why — PeerExchange, for
 * instance, learns a peer's id together with an address that then refuses to dial —
 * and this is the whole contract it needs to hand that id over: no addresses, no
 * relay selection, no NAT reasoning, all of which are HolePunch's own business.
 *
 * Resolving it returns nullptr when hole punching is not enabled, which is exactly
 * what makes the fallback optional at the consumer's side:
 *
 *     if (auto* punch = ctx.services.get<HolePunchService>()) punch->punch(id);
 *
 * The provider registers during attach(), so resolve it in start() (every attach()
 * runs before any start()) rather than in your own attach(), where the provider may
 * not have been attached yet. The pointer is NON-owning and valid while the node is.
 */

#include "librats/util/rats_export.h"
#include "librats/core/result.h"
#include "librats/peer/peer_id.h"

namespace librats {

struct RATS_API HolePunchService {
    virtual ~HolePunchService() = default;

    /// Try to reach `target` by punching. Non-blocking; a successful punch surfaces
    /// as an ordinary peer-connected event. @return success when a rendezvous
    /// started, else why not — routine, needing no handling by the caller:
    /// Errc::already_exists (connected directly), busy (already punching, or in
    /// cooldown after a failure), limit_exceeded (too many punches running),
    /// unsupported (our NAT is symmetric), invalid_state (no external endpoint
    /// known yet, or not running), not_found (no peer can carry the rendezvous),
    /// invalid_argument (`target` is this node). Where a relay could do instead,
    /// it has been asked already (HolePunch::Config::relay_on_failure).
    virtual Status punch(const PeerId& target) = 0;
};

} // namespace librats
