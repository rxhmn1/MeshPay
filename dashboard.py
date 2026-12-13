"""Streamlit dashboard for MeshPay.

Run with:

    streamlit run dashboard.py

The dashboard is a thin view over the same library the CLI uses.  It never
re-implements cryptography or settlement logic.
"""

from __future__ import annotations

import streamlit as st

from meshpaysim import charts
from meshpaysim.attacks import run_all_attacks
from meshpaysim.config import Status
from meshpaysim.demo import (
    DEMO_CLOCK_MS,
    RECEIVER_VPA,
    SENDER_VPA,
    run_custom_demo,
    run_demo,
)
from meshpaysim.experiments import run_success_vs_hops, run_success_vs_relays
from meshpaysim.fraud import FraudEngine, evaluate_dataset, synthetic_dataset

st.set_page_config(page_title="MeshPay", page_icon="📡", layout="wide")

st.markdown(
    """
    <style>
      .block-container { padding-top: 2rem; }
      div[data-testid="stMetricValue"] { font-size: 1.35rem; }
      .small-note { color: #64748b; font-size: 0.9rem; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("📡 MeshPay")
st.caption(
    "An offline UPI-style payment simulation: the sender has no internet, "
    "strangers relay an encrypted packet, and a mock bank settles it exactly once."
)


@st.cache_data(show_spinner=False, ttl=3600)
def cached_attacks() -> list[dict]:
    return [attack.to_dict() for attack in run_all_attacks()]


@st.cache_data(show_spinner=False, ttl=3600)
def cached_fraud(flag_threshold: int, block_threshold: int) -> tuple[dict, list[dict]]:
    engine = FraudEngine(flag_threshold=flag_threshold, block_threshold=block_threshold)
    rows = synthetic_dataset(n_legit=2000, n_fraud=100, seed=2026)
    evaluation = evaluate_dataset(rows, engine, threshold=flag_threshold)
    flagged = []
    for features, label in rows:
        assessment = engine.score(features)
        if assessment.score >= flag_threshold:
            flagged.append(
                {
                    "score": assessment.score,
                    "band": assessment.band,
                    "true_label": "fraud" if label else "legit",
                    "amount_rs": round(features.amount_paise / 100, 2),
                    "hops": features.relay_hops,
                    "velocity_60s": features.velocity_60s,
                    "new_receiver": features.new_receiver,
                    "flags": ", ".join(assessment.flag_codes) or "none",
                }
            )
    flagged.sort(key=lambda row: row["score"], reverse=True)
    return evaluation, flagged[:30]


@st.cache_data(show_spinner=False, ttl=3600)
def cached_experiments(trials: int, seed: int) -> dict[str, list[dict]]:
    relays = run_success_vs_relays(
        relay_counts=[0, 2, 4, 6, 8, 10, 14, 18, 24, 30],
        online_fractions=[0.1, 0.3, 0.6],
        trials=trials,
        seed=seed,
    )
    hops = run_success_vs_hops(
        hop_counts=[1, 2, 3, 4, 5, 6, 7, 8, 10],
        online_fractions=[0.2, 0.4, 0.7],
        trials=max(10, trials // 2),
        seed=seed + 1,
    )
    return {"relays": relays, "hops": hops}


def status_badge(status: str) -> None:
    if status in {Status.APPROVED, Status.FLAGGED_APPROVED}:
        st.success(f"Bank outcome: {status}")
    elif status in {Status.DUPLICATE, "NO_ROUTE"}:
        st.warning(f"Mesh outcome: {status}")
    else:
        st.error(f"Bank outcome: {status}")


if "demo_run" not in st.session_state:
    st.session_state.demo_run = run_custom_demo()

tabs = st.tabs(["Live mesh", "Payments", "Attacks", "Fraud", "Experiments", "About"])

# ------------------------------------------------------------------ live mesh
with tabs[0]:
    st.subheader("Live payment through a line of relays")
    st.markdown(
        "The sender is offline. The packet must hop from phone to phone until an "
        "online relay uploads it. All relays in this view are simulated in one process."
    )
    with st.form("mesh_demo"):
        col1, col2, col3, col4 = st.columns(4)
        relays = col1.slider("Relay nodes", 2, 14, 8)
        online = col2.slider("Fraction online", 0.0, 0.9, 0.4, 0.05)
        amount_rs = col3.number_input("Amount (Rs)", min_value=1, max_value=2000, value=250, step=50)
        seed = col4.number_input("Random seed", min_value=1, max_value=9999, value=7, step=1)
        submitted = st.form_submit_button("Send payment", width="stretch")

    if submitted:
        st.session_state.demo_run = run_custom_demo(
            relays=int(relays),
            online_fraction=float(online),
            seed=int(seed),
            amount=int(amount_rs) * 100,
        )

    run = st.session_state.demo_run
    result = run.mesh_result
    status_badge(result.status)

    metrics = st.columns(6)
    metrics[0].metric("Delivery ticks", result.delivery_ticks if result.delivery_ticks is not None else "—")
    metrics[1].metric("Total ticks", result.total_ticks if result.total_ticks is not None else "—")
    metrics[2].metric("Uploads", result.uploads)
    metrics[3].metric("Duplicates absorbed", result.duplicates)
    metrics[4].metric("Receipt verified", "Yes" if result.receipt_verified else "No")
    metrics[5].metric(
        "Risk score",
        f"{result.bank_result.risk_score}/100" if result.bank_result else "—",
    )

    left, right = st.columns([1.35, 1])
    with left:
        fig = charts.topology_figure(
            run.network.graph(),
            path=result.path,
            title="Relays, connectivity, and the successful delivery path",
        )
        st.pyplot(fig, clear_figure=True)
    with right:
        st.markdown("**Delivery path**")
        st.code(" → ".join(result.path) if result.path else "No path (no online relay reached)")
        st.markdown("**Receipt path**")
        st.code(" → ".join(result.receipt_path) if result.receipt_path else "—")
        st.markdown("**Balances**")
        st.write(
            f"Sender: Rs {run.sender_balance / 100:,.2f}  \n"
            f"Receiver: Rs {run.receiver_balance / 100:,.2f}"
        )
        if result.bank_result:
            st.markdown("**Fraud flags**")
            st.write(", ".join(result.bank_result.risk_flags) or "none")
            st.caption(result.bank_result.message)
        st.markdown("**Replay of the captured envelope**")
        st.write(f"{run.replay_result.status} (original: {run.replay_result.original_status or '—'})")

    with st.expander("What the sender sees versus what a relay sees", expanded=False):
        col1, col2 = st.columns(2)
        with col1:
            st.markdown("**Sender plaintext**")
            st.json(run.payload.to_dict())
        with col2:
            st.markdown("**Relay-visible envelope**")
            st.json(
                {
                    "version": run.envelope.version,
                    "wrapped_key": run.envelope.wrapped_key[:32] + "...",
                    "iv": run.envelope.iv,
                    "ciphertext": run.envelope.ciphertext[:64] + "...",
                    "hops_left": run.envelope.hops_left,
                    "route": list(run.envelope.route),
                    "sender_vpa": "not visible",
                    "amount_paise": "not visible",
                }
            )

    with st.expander("Event trace", expanded=False):
        st.dataframe(result.events, width="stretch", hide_index=True)

# ------------------------------------------------------------------ payments
with tabs[1]:
    st.subheader("Ledger, idempotency, and packet anatomy")
    run = st.session_state.demo_run
    ledger = run.bank.ledger
    stats = run.bank.stats()
    metrics = st.columns(5)
    metrics[0].metric("Ledger transactions", len(ledger))
    metrics[1].metric("Settled", f"Rs {stats['settled_paise'] / 100:,.2f}")
    metrics[2].metric("Packet IDs stored", stats["processed_packet_ids"])
    metrics[3].metric("Nonces stored", stats["seen_nonces"])
    metrics[4].metric("Bank submissions", stats["submissions"])

    st.markdown("**Ledger**")
    st.dataframe(ledger, width="stretch", hide_index=True)

    st.markdown("**Audit log**")
    st.dataframe(run.bank.audit, width="stretch", hide_index=True)

    col1, col2 = st.columns([1, 1])
    with col1:
        st.markdown("**Account balances**")
        st.dataframe(
            [
                {"VPA": vpa, "Balance (Rs)": round(value["balance_paise"] / 100, 2), "History": value["history"]}
                for vpa, value in run.bank.accounts_snapshot().items()
            ],
            width="stretch",
            hide_index=True,
        )
    with col2:
        st.markdown("**Replay now**")
        st.caption(
            "The bank has already processed this packet. A replay must return the stored "
            "outcome and leave the ledger untouched."
        )
        if st.button("Submit the captured envelope again", width="stretch"):
            replay = run.bank.submit(run.envelope)
            st.session_state.last_manual_replay = replay
        last = st.session_state.get("last_manual_replay")
        if last:
            st.info(f"{last.status} — {last.message}")

    with st.expander("Packet anatomy", expanded=False):
        st.json(
            {
                "plaintext": run.payload.to_dict(),
                "envelope": {
                    "envelope_id": run.envelope.envelope_id,
                    "ciphertext_bytes": len(run.envelope.ciphertext),
                    "wrapped_key_bytes": len(run.envelope.wrapped_key),
                },
            }
        )

# ------------------------------------------------------------------ attacks
with tabs[2]:
    st.subheader("Attack suite")
    st.markdown(
        "Each scenario starts with a fresh bank. A scenario passes only if the bank "
        "returns the expected rejection **and** the total money supply is unchanged."
    )
    if st.button("Run all attacks", type="primary"):
        with st.spinner("Running replay, flood, tamper, expiry and forgery scenarios..."):
            st.session_state.attacks = cached_attacks()

    attacks = st.session_state.get("attacks")
    if attacks:
        passed = sum(1 for attack in attacks if attack["passed"])
        metrics = st.columns(3)
        metrics[0].metric("Scenarios passed", f"{passed}/{len(attacks)}")
        metrics[1].metric("Total attempts", sum(attack["attempts"] for attack in attacks))
        metrics[2].metric(
            "Unintended money movement",
            sum(abs(attack["total_supply_delta_paise"]) for attack in attacks),
        )
        st.dataframe(
            [
                {
                    "Attack": attack["name"],
                    "Attempts": attack["attempts"],
                    "Bank outcomes": ", ".join(f"{k}:{v}" for k, v in attack["observed"].items()),
                    "Sender delta (paise)": attack["sender_delta_paise"],
                    "Supply delta (paise)": attack["total_supply_delta_paise"],
                    "Result": "PASS" if attack["passed"] else "FAIL",
                }
                for attack in attacks
            ],
            width="stretch",
            hide_index=True,
        )
        fig = charts.plot_attack_outcomes(attacks)
        st.pyplot(fig, clear_figure=True)
        with st.expander("What each attack proves", expanded=False):
            for attack in attacks:
                st.markdown(f"**{attack['name']}** — {attack['description']}  \n{attack['expected']}")
    else:
        st.info("Click **Run all attacks** to execute the ten adversarial scenarios.")

# ------------------------------------------------------------------ fraud
with tabs[3]:
    st.subheader("Fraud detection layer")
    st.markdown(
        "The engine is an explainable rule set. The dataset is synthetic and deliberately "
        "imbalanced (about 5% fraud), so precision, recall and AUC matter more than accuracy."
    )
    col1, col2 = st.columns(2)
    flag_threshold = col1.slider("Review threshold", 20, 70, 40)
    block_threshold = col2.slider("Hard-block threshold", 60, 95, 80)
    evaluation, flagged = cached_fraud(flag_threshold, block_threshold)
    metrics = st.columns(5)
    metrics[0].metric("Precision", f"{evaluation['precision']:.3f}")
    metrics[1].metric("Recall", f"{evaluation['recall']:.3f}")
    metrics[2].metric("F1", f"{evaluation['f1']:.3f}")
    metrics[3].metric("AUC", f"{evaluation['auc']:.3f}")
    metrics[4].metric("Fraud rate", f"{evaluation['fraud_rate'] * 100:.1f}%")

    left, right = st.columns(2)
    with left:
        st.pyplot(charts.plot_fraud_scores(evaluation), clear_figure=True)
    with right:
        st.pyplot(charts.plot_precision_recall(evaluation), clear_figure=True)

    st.markdown(f"**Highest-scoring transactions at threshold {flag_threshold}**")
    st.dataframe(flagged, width="stretch", hide_index=True)
    with st.expander("Features and weights", expanded=False):
        st.markdown(
            """
            * `amount_outlier` — amount versus the sender's own history (up to 35 points)
            * `large_amount` — absolute amount bands (10–20)
            * `new_receiver` — first payment to this receiver (10)
            * `high_velocity` — 3+ / 5+ payments in 60 seconds (15–30)
            * `unusual_hour` — 00:00–05:59 local time (10)
            * `round_amount` — round-hundred amount at or above Rs 1,000 (5)
            * `long_relay_chain` — 4+ / 6+ hops (8–15)
            * `receiver_fan_in` — many distinct senders recently (15–25)
            * `same_amount_burst` — repeated identical amount (10)
            * `replay_probing` — recent replay attempts by the sender (10–20)
            * `new_account` — fewer than two prior payments (5)
            """
        )

# ------------------------------------------------------------------ experiments
with tabs[4]:
    st.subheader("Reproducible experiments")
    st.markdown(
        "These runs reuse one bank and reset transaction state between trials. "
        "The full CLI run uses more trials and writes every chart and CSV to disk."
    )
    col1, col2, col3 = st.columns(3)
    trials = col1.slider("Trials per point", 10, 60, 20, 5)
    seed = col2.number_input("Experiment seed", 1, 9999, 2026, 1)
    run_clicked = col3.button("Run experiments", type="primary", width="stretch")
    if run_clicked:
        st.session_state.exp_args = (int(trials), int(seed))
    if "exp_args" in st.session_state:
        exp_trials, exp_seed = st.session_state.exp_args
        with st.spinner("Running mesh trials..."):
            data = cached_experiments(exp_trials, exp_seed)
        st.pyplot(charts.plot_success_vs_relays(data["relays"]), clear_figure=True)
        st.pyplot(charts.plot_success_vs_hops(data["hops"]), clear_figure=True)
        st.pyplot(charts.plot_latency(data["relays"]), clear_figure=True)
        with st.expander("Raw aggregate rows", expanded=False):
            st.markdown("**Relay experiments**")
            st.dataframe(data["relays"], width="stretch", hide_index=True)
            st.markdown("**Hop experiments**")
            st.dataframe(data["hops"], width="stretch", hide_index=True)
    else:
        st.info("Click **Run experiments** to generate the success-rate charts in the browser.")

# ------------------------------------------------------------------ about
with tabs[5]:
    st.subheader("How the simulation works")
    st.markdown(
        """
        **Actors.** An offline sender, a receiver, relay phones (online or offline), and a
        mock bank. Relay links are simulated by handing dictionaries between objects in one
        Python process.

        **Packet.** `packet_id`, sender VPA, receiver VPA, amount in paise, a 256-bit nonce,
        `created_at`, `expires_at`. The plaintext is signed with the sender's Ed25519 device
        key, encrypted with a one-time AES-256-GCM key, and that key is wrapped with the
        bank's RSA-OAEP public key.

        **Exactly once.** The bank reserves the packet ID under one lock before moving money.
        Every later copy returns the stored result as `DUPLICATE`.

        **Replay protection.** A short TTL rejects stale packets; the nonce store rejects a
        valid packet whose nonce was already used, even if its packet ID changed.

        **Fraud.** The bank extracts features from the authenticated payload and account
        history, scores them with weighted rules, and either approves, flags, or blocks.

        **Receipts.** The bank signs the settlement result with RSA-PSS. The sender verifies
        the signature with the bank's signing public key.
        """
    )
    st.markdown("**Commands**")
    st.code(
        "python -m meshpaysim demo\n"
        "python -m meshpaysim demo --http\n"
        "python -m meshpaysim attack\n"
        "python -m meshpaysim simulate --trials 60\n"
        "python -m meshpaysim serve\n"
        "streamlit run dashboard.py",
        language="powershell",
    )
    st.markdown("**Honest limitations**")
    st.markdown(
        """
        * Not real UPI, NPCI, or a bank. No real money or settlement.
        * Bluetooth and the internet are simulated; the optional HTTP bank is localhost only.
        * Stolen phones, compromised device keys, malicious relays that drop packets, Sybil
          identities, metadata/traffic analysis, and key management/HSM are out of scope.
        * Offline double-spend is not solved: two packets created offline can both clear if
          the balance covers them. Fraud velocity rules and per-device offline exposure caps
          are mitigations, not a complete protocol fix.
        * The idempotency store is in memory; production needs a durable atomic store.
        """
    )
