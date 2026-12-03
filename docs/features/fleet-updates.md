# Fleet updates: where the endpoints stand against their rings

The operator's question is "is my fleet where its policy says it should be, and if not, what is holding it?", not
"which build is selected". **Endpoints › Atualizações** (`/updates`, every role of the tenant) answers it with one
block per release ring and one row per platform. Choosing builds, rings and gates stays in **Plataforma**
([release-rings.md](release-rings.md), [agent-releases.md](agent-releases.md)).

- Backend: `backend/openedr/api/routes_fleet.py` (`GET /api/updates/fleet`).
- Console: `web/src/pages/devices/FleetUpdatesPage.tsx`, client in `web/src/api/fleet.ts`.

## Three sources, never mixed

| What | Where it comes from | Fields |
| --- | --- | --- |
| What the ring **offers** for the platform | `release_rings.resolve`: the same resolution as the catalog and the install plan | `release`, `since`, `pinned`, `downgrade_until`, `notes`, `held` |
| What the endpoints **report** | `device_update_status` and the `<update>` element of their status | `states`, `failing`, `staged`, `deferred`, `modes`, `not_following`, `last_reported_at` |
| Whether they **talk at all** | presence (the device list's "online") | `silent` |

A host that stopped reporting is not "behind": it is silent, counted apart, and its last known version still counts in
`states`. A ring that offers nothing for a platform (`release: null`, with `awaiting_base` or `pinned_missing` in
`notes`) has its hosts in `unknown`, never in `outdated`.

## `GET /api/updates/fleet`

Any authenticated user of the tenant. Counts are the tenant's active devices (audit M2); one `GROUP BY`, never the
devices loaded one by one.

```
{
  "generated_at", "default": "<default ring>",
  "totals": { …counts },
  "rings": [{
    "name", "position", "is_default", "description", "soak_hours", "min_healthy_pct", "auto_progress",
    "groups": ["<tenant groups assigned to the ring>"],
    …counts,
    "targets": [{
      "target": "x86_64 | aarch64 | windows-x86_64", "os": "linux | windows",
      "release": {"id", "version", "channel"} | null, "since", "pinned", "downgrade_until",
      "notes": ["awaiting_promotion | gate_blocked | empty_ring | pinned_missing | awaiting_base"],
      "held": <gate> | null,
      …counts
    }]
  }]
}
```

Counts:

| Field | Meaning |
| --- | --- |
| `devices` | active devices of the tenant in the cell |
| `states` | `current`, `outdated`, `ahead`, `unknown`: the reported version against the one the ring offers (`routes_devices.update_state`, the same rule as the device list's "Atualização" filter). A bad update check counts as `outdated` |
| `failing` | update check bad (never checked, no success for 72 h, failing streak): a subset of `outdated` |
| `staged` | a version downloaded and waiting to be installed (`pendingVersion`) |
| `deferred` | `window`, `scheduled`, `paused`: why the last run left the product alone (`productDeferred`) |
| `modes` | `auto`, `scheduled`, `paused`, `unreported`: how the endpoint is told to update (`productMode`) |
| `silent` | not in contact within the presence window, or silenced |
| `not_following` | assigned to the ring but reading another catalog (an agent before the ring contract §16) |

`held` is the gate of the previous ring for the candidate waiting there (`source`, `candidate`, `soak_hours`,
`elapsed_hours`, `required_pct`, `passed`, `blockers`). Its host counts (`hosts`, `healthy`, `healthy_pct`,
`rolled_back`) are platform-wide, so they are `null` for everyone but platform administrators. A target that the
installation neither ships nor runs in a ring is left out of that ring.

## Windows hosts have an update target

The rings resolve every release target, `windows-x86_64` included. The device's update state used to judge Linux
hosts only (a Windows device was always `unknown`). It now uses `agent_release.device_target` for the device and
`release_rings.target_hosts` for its SQL twin, in the device card, the list filter, its facet and this view.

## From a count to the devices

`GET /api/devices` and `/api/devices/facets` take `ring=<name>`: the ring the device is assigned to (its own, else
its group's, else the default; `routes_devices._ring_expr`). A name that is not a valid ring name is `400`; a valid
name of no ring matches nothing. Two more filters exist for the view's pivots, built from the same expressions it
counts with: `target=x86_64|aarch64|windows-x86_64` (`release_rings.target_hosts`: the architecture, not only the OS)
and `update_check=bad|ok` (`device_health.update_bad_expr`). Every count links to the list with `state=active` (the
view counts no other), `ring`, `target` and the state: `update=current|ahead|unknown`, "atrás" as
`update=outdated&update_check=ok` (a failing host counts inside `outdated`, so it is left out), "com falha" as
`update_check=bad`, and "sem contato" as `online=false`. "8 atrás" opens exactly those eight, and the tests of
`tests/test_fleet_updates.py` reconcile each count of a cell with its list.

The summary shows one tile per state (they add up to the active fleet), the rate as "N% dos M que informaram a versão"
(only the offered version counts; ahead of it is a ring that went back), and "Sem contato com o agente" apart, since
a silent host is also counted in a state by its last report. "Sem versão informada" says how many are in a ring that
offers no version and how many have not reported yet.

## What the view does not do yet

- The next maintenance window of each policy is not shown: `deferred.window` says how many hosts are waiting for one,
  not when it opens.
- It does not change anything: assigning rings, promoting, pinning and pausing stay where they are.
- `failing` has no device-list filter of its own: its link opens the `outdated` hosts of the cell.
