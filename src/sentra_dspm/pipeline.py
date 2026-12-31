"""Main 3-tier hybrid DSPM scanning pipeline (Tier 0 -> Tier 1 -> Tier 2 -> Tier 3)."""

from __future__ import annotations

import csv
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from sentra_dspm.ai.guardrails import (
    InjectionGuardBackend,
    detect_prompt_injection,
    enforce_deterministic_veto,
    prepare_safe_llm_samples,
    sanitize_untrusted_text,
)
from sentra_dspm.ai.llm_client import (
    BaseLLMClassifier,
    create_llm_classifier,
    create_semantic_guard,
)
from sentra_dspm.config import ScanConfig
from sentra_dspm.context.freetext import scan_free_text_cell
from sentra_dspm.context.headers import HeaderSignal, analyze_header
from sentra_dspm.context.structured_payloads import scan_structured_payload
from sentra_dspm.detectors.credit_card import detect_credit_card
from sentra_dspm.detectors.dob import parse_dob_candidate
from sentra_dspm.detectors.email import detect_email
from sentra_dspm.detectors.person_name import NERBackend, detect_person_name
from sentra_dspm.detectors.phone import detect_phone
from sentra_dspm.detectors.ssn import detect_ssn
from sentra_dspm.ingestion import ColumnStats, is_null_like, iter_csv_chunks, iter_csv_string_chunks
from sentra_dspm.masking import mask_value
from sentra_dspm.models import (
    CellFinding,
    ColumnSummary,
    DetectionMatch,
    DetectionTier,
    EntityType,
    ScanMetrics,
    ScanReport,
    SecurityAudit,
)
from sentra_dspm.risk import compute_risk_summary
from sentra_dspm.suppression import SuppressionEngine


@dataclass
class _ColumnAccumulator:
    stats: ColumnStats
    header_signal: HeaderSignal
    entity_matches: dict[EntityType, list[tuple[int, DetectionMatch]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    dob_candidates: list[tuple[int, str, date]] = field(default_factory=list)
    split_dob_values: list[tuple[int, str]] = field(default_factory=list)
    free_text_findings: list[tuple[int, DetectionMatch]] = field(default_factory=list)
    locked_counts: dict[EntityType, int] = field(default_factory=lambda: defaultdict(int))
    prompt_injection_suspected: bool = False
    is_suppressed_column: bool = False


def _evaluate_dob_distribution(
    dob_candidates: list[tuple[int, str, date]],
    non_empty_count: int,
    header_signal: HeaderSignal,
    is_person_table: bool,
) -> tuple[bool, float, list[str], bool]:
    """Decide whether a column of plausible dates represents DATE_OF_BIRTH.

    Returns (is_dob, confidence, reasons, is_gray_zone).
    """
    if non_empty_count == 0 or not dob_candidates:
        return False, 0.0, [], False

    ratio = len(dob_candidates) / non_empty_count
    if ratio < 0.45:
        return False, 0.0, [], False

    if header_signal.is_negative_for_dob:
        return False, 0.0, ["negative_dob_header"], False

    years = [d.year for _, _, d in dob_candidates]
    min_yr, max_yr = min(years), max(years)
    current_yr = date.today().year
    sorted_years = sorted(years)
    median_yr = sorted_years[len(sorted_years) // 2]
    year_span = max_yr - min_yr

    # Strong positive header (dob, birth_date, birthday)
    if header_signal.likely_entity == EntityType.DATE_OF_BIRTH:
        return True, 0.97, [header_signal.reason, "plausible_birth_dates"], False

    # Recent-only cluster (e.g. all dates within last 4 years) -> likely operational/order dates
    if min_yr >= current_yr - 4:
        return False, 0.15, ["recent_dates_cluster_non_dob"], False

    # Neutral or generic header: inspect age plausibility + cross-column person context
    has_adult_birth_profile = (median_yr <= current_yr - 15) and (max_yr <= current_yr - 5)
    if has_adult_birth_profile and is_person_table:
        reasons = ["cross_column_person_context", "human_birth_year_distribution"]
        if year_span >= 5 or len(years) <= 3:
            # Generic header with strong birth profile -> gray zone if LLM enabled, else DOB
            return True, 0.76, reasons, True
        return True, 0.65, reasons, True

    if has_adult_birth_profile:
        # Plausible birth years without clear header or person context -> gray zone
        return False, 0.50, ["ambiguous_historical_dates"], True

    return False, 0.25, ["ambiguous_date_range"], False


class DSPMScanner:
    """Hybrid 3-tier DSPM CSV scanner."""

    def __init__(
        self,
        config: ScanConfig | None = None,
        llm_classifier: BaseLLMClassifier | None = None,
        suppression: SuppressionEngine | None = None,
        ner_backend: NERBackend | None = None,
        semantic_guard: InjectionGuardBackend | None = None,
    ) -> None:
        self.config = config or ScanConfig()
        self.llm = llm_classifier if llm_classifier is not None else create_llm_classifier(self.config)
        self.suppression = suppression or SuppressionEngine()
        self.ner_backend = ner_backend
        self.semantic_guard = (
            semantic_guard
            if semantic_guard is not None
            else (create_semantic_guard(self.config) if self.llm.enabled else None)
        )

    def scan_file(self, file_path: str | Path) -> ScanReport:
        """Scan a CSV file from disk using streaming chunks."""
        path = Path(file_path)
        headers, chunks = iter_csv_chunks(path, chunk_size=self.config.chunk_size)
        return self._run_scan(str(path), headers, chunks)

    def scan_csv_string(self, csv_text: str, source_name: str = "<memory>") -> ScanReport:
        """Scan CSV content directly from an in-memory string."""
        headers, chunks = iter_csv_string_chunks(csv_text, chunk_size=self.config.chunk_size)
        return self._run_scan(source_name, headers, chunks)

    def _run_scan(
        self,
        source_name: str,
        headers: list[str],
        chunks: Any,
    ) -> ScanReport:
        start = time.perf_counter()
        security = SecurityAudit()

        if not headers:
            elapsed_ms = (time.perf_counter() - start) * 1000
            return ScanReport(
                file_path=source_name,
                security=security,
                metrics=ScanMetrics(elapsed_ms=round(elapsed_ms, 2)),
            )

        accumulators: list[_ColumnAccumulator] = []
        for idx, header in enumerate(headers):
            acc = _ColumnAccumulator(
                stats=ColumnStats(name=header, index=idx),
                header_signal=analyze_header(header),
                is_suppressed_column=self.suppression.is_column_ignored(header),
            )
            # Check headers themselves for indirect prompt injection
            header_inj = detect_prompt_injection(header)
            if header_inj:
                acc.prompt_injection_suspected = True
                security.prompt_injection_flags += 1
                security.flagged_locations.append(f"header:{header[:40]}")
            accumulators.append(acc)

        total_rows = 0

        # --- Pass 1: Tier 0 + Tier 1 + Cell-level Tier 2 streaming ---
        for chunk in chunks:
            for row_idx, row in chunk:
                total_rows += 1
                for col_idx, raw_val in enumerate(row):
                    acc = accumulators[col_idx]
                    if is_null_like(raw_val):
                        continue

                    val = raw_val.strip()
                    st = acc.stats
                    st.non_empty_count += 1
                    st.total_char_length += len(val)
                    if len(val) > st.max_char_length:
                        st.max_char_length = len(val)
                    if len(val.split()) >= 4:
                        st.multi_word_count += 1
                    if len(st.samples) < max(self.config.max_sample_cells_for_llm, 12):
                        st.samples.append(val)

                    # Security check: detect prompt-injection payloads in untrusted cell data
                    if len(val) >= 18 and detect_prompt_injection(val):
                        acc.prompt_injection_suspected = True
                        security.prompt_injection_flags += 1
                        if len(security.flagged_locations) < 50:
                            security.flagged_locations.append(f"row:{row_idx}:col:{st.name}")

                    sig = acc.header_signal
                    if acc.is_suppressed_column:
                        continue

                    # Embedded JSON/XML structured payload check (e.g. log/metadata columns)
                    if val[0] in ("{", "[", "<"):
                        payload_matches = scan_structured_payload(val, self.config)
                        if payload_matches:
                            for m in payload_matches:
                                if self.suppression.is_match_suppressed(st.name, m.entity_type, m.raw_match):
                                    security.suppressed_findings += 1
                                    continue
                                acc.free_text_findings.append((row_idx, m))
                                if m.deterministic_lock:
                                    acc.locked_counts[m.entity_type] += 1
                            continue

                    # Split DOB component column check (e.g. birth_year, birth_month, birth_day)
                    if sig.dob_part is not None and val.isdigit():
                        num = int(val)
                        if (
                            (sig.dob_part == "year" and self.config.min_birth_year <= num <= self.config.max_birth_year)
                            or (sig.dob_part == "month" and 1 <= num <= 12)
                            or (sig.dob_part == "day" and 1 <= num <= 31)
                        ):
                            acc.split_dob_values.append((row_idx, val))
                            continue

                    is_cell_free_text = (
                        sig.is_free_text_header
                        or len(val) >= 50
                        or (len(val.split()) >= 6)
                    )

                    if is_cell_free_text:
                        ft_matches = scan_free_text_cell(val, self.config)
                        if self.ner_backend is not None:
                            for person in self.ner_backend.extract_persons(val):
                                ft_matches.append(
                                    DetectionMatch(
                                        entity_type=EntityType.PERSON_NAME,
                                        confidence=0.90,
                                        raw_match=person,
                                        masked_value=mask_value(person, EntityType.PERSON_NAME),
                                        tier=DetectionTier.TIER_2_CONTEXT_NLP,
                                        reasons=["pluggable_ner_backend"],
                                        deterministic_lock=False,
                                    )
                                )
                        for m in ft_matches:
                            if self.suppression.is_match_suppressed(st.name, m.entity_type, m.raw_match):
                                security.suppressed_findings += 1
                                continue
                            acc.free_text_findings.append((row_idx, m))
                            if m.deterministic_lock:
                                acc.locked_counts[m.entity_type] += 1
                        continue

                    # Structured cell Tier 1 deterministic checks (ordered by specificity)
                    matched_structured = False

                    email_m = detect_email(val)
                    if email_m is not None:
                        if self.suppression.is_match_suppressed(st.name, EntityType.EMAIL, email_m.raw_match):
                            security.suppressed_findings += 1
                        else:
                            acc.entity_matches[EntityType.EMAIL].append((row_idx, email_m))
                            if email_m.deterministic_lock:
                                acc.locked_counts[EntityType.EMAIL] += 1
                        matched_structured = True

                    if not matched_structured:
                        cc_m = detect_credit_card(val)
                        if cc_m is not None:
                            if self.suppression.is_match_suppressed(st.name, EntityType.CREDIT_CARD, cc_m.raw_match):
                                security.suppressed_findings += 1
                            else:
                                acc.entity_matches[EntityType.CREDIT_CARD].append((row_idx, cc_m))
                                if cc_m.deterministic_lock:
                                    acc.locked_counts[EntityType.CREDIT_CARD] += 1
                            matched_structured = True

                    if not matched_structured:
                        ssn_m = detect_ssn(
                            val,
                            strict_ssa=self.config.strict_ssa,
                            allow_unformatted=(sig.likely_entity == EntityType.US_SSN),
                        )
                        if ssn_m is not None:
                            if self.suppression.is_match_suppressed(st.name, EntityType.US_SSN, ssn_m.raw_match):
                                security.suppressed_findings += 1
                            else:
                                acc.entity_matches[EntityType.US_SSN].append((row_idx, ssn_m))
                                if ssn_m.deterministic_lock:
                                    acc.locked_counts[EntityType.US_SSN] += 1
                            matched_structured = True

                    if not matched_structured:
                        phone_m = detect_phone(
                            val,
                            default_region=self.config.default_phone_region,
                            allow_unformatted=(sig.likely_entity == EntityType.PHONE_NUMBER),
                        )
                        if phone_m is not None:
                            if self.suppression.is_match_suppressed(st.name, EntityType.PHONE_NUMBER, phone_m.raw_match):
                                security.suppressed_findings += 1
                            else:
                                acc.entity_matches[EntityType.PHONE_NUMBER].append((row_idx, phone_m))
                                if phone_m.deterministic_lock:
                                    acc.locked_counts[EntityType.PHONE_NUMBER] += 1
                            matched_structured = True

                    if not matched_structured:
                        dob_res = parse_dob_candidate(
                            val,
                            min_birth_year=self.config.min_birth_year,
                            max_birth_year=self.config.max_birth_year,
                        )
                        if dob_res is not None and dob_res.is_plausible_dob:
                            if self.suppression.is_match_suppressed(st.name, EntityType.DATE_OF_BIRTH, val):
                                security.suppressed_findings += 1
                            else:
                                acc.dob_candidates.append((row_idx, val, dob_res.parsed_date))
                            matched_structured = True

                    if not matched_structured:
                        name_m = detect_person_name(
                            val,
                            allow_single_token=sig.is_single_name_part,
                            header_supports_name=(sig.likely_entity == EntityType.PERSON_NAME),
                            header_negates_name=sig.is_negative_for_person,
                        )
                        if name_m is not None:
                            if self.suppression.is_match_suppressed(st.name, EntityType.PERSON_NAME, name_m.raw_match):
                                security.suppressed_findings += 1
                            else:
                                acc.entity_matches[EntityType.PERSON_NAME].append((row_idx, name_m))

        # --- Pass 2: Tier 2 Cross-Column Context & Tier 3 Guardrailed LLM Escalation ---
        # Determine if table has person-centric PII columns (informs ambiguous DOB / Name columns)
        confirmed_person_signals = 0
        for acc in accumulators:
            if acc.stats.non_empty_count == 0:
                continue
            for etype in (EntityType.EMAIL, EntityType.US_SSN, EntityType.PHONE_NUMBER, EntityType.CREDIT_CARD):
                if len(acc.entity_matches[etype]) / acc.stats.non_empty_count >= 0.4:
                    confirmed_person_signals += 1
            if acc.header_signal.likely_entity == EntityType.PERSON_NAME and acc.header_signal.strength >= 0.85:
                confirmed_person_signals += 1
        is_person_table = confirmed_person_signals >= 1

        # Detect split DOB column groups (e.g., birth_year + birth_month + birth_day)
        valid_split_dob_parts: set[str] = set()
        for acc in accumulators:
            if (
                acc.header_signal.dob_part is not None
                and acc.stats.non_empty_count > 0
                and (len(acc.split_dob_values) / acc.stats.non_empty_count) >= 0.60
            ):
                valid_split_dob_parts.add(acc.header_signal.dob_part)
        has_split_dob_group = len(valid_split_dob_parts) >= 2

        column_summaries: list[ColumnSummary] = []
        all_cell_findings: list[CellFinding] = []
        total_llm_tokens = 0
        total_llm_cost = 0.0

        for acc in accumulators:
            st = acc.stats
            sig = acc.header_signal

            if acc.is_suppressed_column:
                column_summaries.append(
                    ColumnSummary(
                        column_name=st.name,
                        column_index=st.index,
                        non_empty_count=st.non_empty_count,
                        reasons=["suppressed_column_rule"],
                        prompt_injection_suspected=acc.prompt_injection_suspected,
                    )
                )
                continue

            # Split DOB component column (e.g., birth_year / birth_month / birth_day)
            if (
                has_split_dob_group
                and sig.dob_part in valid_split_dob_parts
                and acc.split_dob_values
            ):
                match_count = len(acc.split_dob_values)
                for row_idx, _raw_part in acc.split_dob_values:
                    if len(all_cell_findings) < self.config.max_cell_findings:
                        all_cell_findings.append(
                            CellFinding(
                                row_index=row_idx,
                                column_name=st.name,
                                entity_type=EntityType.DATE_OF_BIRTH,
                                confidence=0.94,
                                masked_value="**",
                                tier=DetectionTier.TIER_2_CONTEXT_NLP,
                                reasons=["split_dob_column_group", sig.reason],
                                deterministic_lock=False,
                            )
                        )
                column_summaries.append(
                    ColumnSummary(
                        column_name=st.name,
                        column_index=st.index,
                        detected_entities=[EntityType.DATE_OF_BIRTH],
                        primary_entity=EntityType.DATE_OF_BIRTH,
                        confidence=0.94,
                        match_count=match_count,
                        non_empty_count=st.non_empty_count,
                        match_ratio=round(match_count / st.non_empty_count, 4),
                        tier=DetectionTier.TIER_2_CONTEXT_NLP,
                        reasons=["split_dob_column_group", sig.reason],
                        prompt_injection_suspected=acc.prompt_injection_suspected,
                    )
                )
                continue

            is_free_text = sig.is_free_text_header or st.is_likely_free_text

            # 1. Free-text columns report every embedded PII finding
            if is_free_text or acc.free_text_findings:
                ft_entities: list[EntityType] = []
                for row_idx, m in acc.free_text_findings:
                    if m.entity_type not in ft_entities:
                        ft_entities.append(m.entity_type)
                    if len(all_cell_findings) < self.config.max_cell_findings:
                        all_cell_findings.append(
                            CellFinding(
                                row_index=row_idx,
                                column_name=st.name,
                                entity_type=m.entity_type,
                                confidence=m.confidence,
                                masked_value=m.masked_value,
                                tier=m.tier,
                                reasons=m.reasons,
                                deterministic_lock=m.deterministic_lock,
                            )
                        )

                if is_free_text:
                    match_count = len(acc.free_text_findings)
                    column_summaries.append(
                        ColumnSummary(
                            column_name=st.name,
                            column_index=st.index,
                            detected_entities=ft_entities,
                            primary_entity=ft_entities[0] if len(ft_entities) == 1 else None,
                            confidence=0.92 if ft_entities else 0.0,
                            match_count=match_count,
                            non_empty_count=st.non_empty_count,
                            match_ratio=round(min(1.0, match_count / st.non_empty_count), 4)
                            if st.non_empty_count
                            else 0.0,
                            tier=DetectionTier.TIER_2_CONTEXT_NLP if ft_entities else None,
                            is_free_text=True,
                            reasons=["free_text_embedded_scan"] if ft_entities else ["free_text_clean"],
                            prompt_injection_suspected=acc.prompt_injection_suspected,
                        )
                    )
                    continue

            if st.non_empty_count == 0:
                column_summaries.append(
                    ColumnSummary(
                        column_name=st.name,
                        column_index=st.index,
                        prompt_injection_suspected=acc.prompt_injection_suspected,
                    )
                )
                continue

            # 2. Structured column evaluation
            best_entity: EntityType | None = None
            best_conf = 0.0
            best_tier: DetectionTier | None = None
            best_reasons: list[str] = []
            is_locked = False
            is_gray_zone = False

            # Check Tier 1 deterministic entities first (Email, CC, SSN, Phone)
            for etype in (EntityType.EMAIL, EntityType.CREDIT_CARD, EntityType.US_SSN, EntityType.PHONE_NUMBER):
                matches = acc.entity_matches[etype]
                if not matches:
                    continue
                ratio = len(matches) / st.non_empty_count
                avg_conf = sum(m.confidence for _, m in matches) / len(matches)
                if ratio >= 0.50 or (ratio >= 0.25 and sig.likely_entity == etype):
                    best_entity = etype
                    best_conf = round(avg_conf, 4)
                    best_tier = DetectionTier.TIER_1_DETERMINISTIC
                    best_reasons = list(dict.fromkeys(matches[0][1].reasons))
                    if sig.likely_entity == etype:
                        best_reasons.append(sig.reason)
                    is_locked = acc.locked_counts[etype] >= max(1, int(len(matches) * 0.5))
                    break

            # Check DATE_OF_BIRTH candidates
            if best_entity is None and acc.dob_candidates:
                is_dob, dob_conf, dob_reasons, dob_gray = _evaluate_dob_distribution(
                    acc.dob_candidates,
                    st.non_empty_count,
                    sig,
                    is_person_table,
                )
                if is_dob:
                    best_entity = EntityType.DATE_OF_BIRTH
                    best_conf = dob_conf
                    best_tier = DetectionTier.TIER_2_CONTEXT_NLP
                    best_reasons = dob_reasons
                    is_gray_zone = dob_gray
                elif dob_gray:
                    best_conf = dob_conf
                    best_reasons = dob_reasons
                    is_gray_zone = True

            # Check PERSON_NAME candidates
            if best_entity is None and acc.entity_matches[EntityType.PERSON_NAME]:
                name_matches = acc.entity_matches[EntityType.PERSON_NAME]
                ratio = len(name_matches) / st.non_empty_count
                avg_conf = sum(m.confidence for _, m in name_matches) / len(name_matches)
                if ratio >= 0.50 and avg_conf >= 0.78:
                    best_entity = EntityType.PERSON_NAME
                    best_conf = round(avg_conf, 4)
                    best_tier = DetectionTier.TIER_2_CONTEXT_NLP
                    best_reasons = list(dict.fromkeys(name_matches[0][1].reasons))
                    if sig.likely_entity == EntityType.PERSON_NAME:
                        best_reasons.append(sig.reason)
                elif ratio >= 0.50 and avg_conf >= 0.45:
                    # Unverified title-case pairs -> gray zone candidate for Tier 3
                    best_conf = round(avg_conf, 4)
                    best_reasons = ["gray_zone_possible_person_name"]
                    is_gray_zone = True

            # 3. Tier 3 Guardrailed LLM Escalation (ONLY for non-locked gray-zone columns)
            escalated = False
            if is_gray_zone and not is_locked and self.llm.enabled:
                escalated = True
                safe_samples, inj_hits, anom_filtered, sem_blocks = prepare_safe_llm_samples(
                    st.samples,
                    max_samples=self.config.max_sample_cells_for_llm,
                    max_len=self.config.max_sample_char_length,
                    semantic_guard=self.semantic_guard,
                )
                security.anomalous_samples_filtered += anom_filtered
                security.semantic_guard_blocks += sem_blocks
                if inj_hits:
                    acc.prompt_injection_suspected = True

                neighbor_headers = [
                    sanitize_untrusted_text(h, max_len=50)
                    for i, h in enumerate(headers)
                    if i != st.index
                ][:10]

                payload: dict[str, Any] = {
                    "column_id": f"col_{st.index}",
                    "header": sanitize_untrusted_text(st.name, max_len=60),
                    "neighbor_headers": neighbor_headers,
                    "non_empty_count": st.non_empty_count,
                    "avg_char_length": round(st.avg_char_length, 1),
                    "samples": safe_samples,
                }
                if acc.dob_candidates:
                    yrs = [d.year for _, _, d in acc.dob_candidates]
                    payload["date_year_range"] = [min(yrs), max(yrs)]

                llm_result = self.llm.classify_column(payload)
                security.llm_calls_made += 1
                total_llm_tokens += llm_result.estimated_tokens
                total_llm_cost += llm_result.estimated_cost_usd
                if llm_result.fallback_triggered:
                    security.llm_fallbacks_triggered += 1

                final_entity, vetoed = enforce_deterministic_veto(
                    best_entity, is_locked, llm_result.decision
                )
                if vetoed:
                    security.deterministic_vetoes += 1
                elif llm_result.decision is not None:
                    best_entity = final_entity
                    best_conf = round(llm_result.decision.confidence, 4)
                    best_tier = DetectionTier.TIER_3_LLM_ESCALATION
                    best_reasons = [
                        f"llm_{llm_result.model_used or 'classified'}",
                        sanitize_untrusted_text(llm_result.decision.rationale, max_len=100),
                    ]

            # Record confirmed cell findings for this structured column
            match_count = 0
            if best_entity == EntityType.DATE_OF_BIRTH:
                match_count = len(acc.dob_candidates)
                for row_idx, raw_date, _parsed in acc.dob_candidates:
                    if len(all_cell_findings) < self.config.max_cell_findings:
                        all_cell_findings.append(
                            CellFinding(
                                row_index=row_idx,
                                column_name=st.name,
                                entity_type=EntityType.DATE_OF_BIRTH,
                                confidence=best_conf,
                                masked_value=mask_value(raw_date, EntityType.DATE_OF_BIRTH),
                                tier=best_tier or DetectionTier.TIER_2_CONTEXT_NLP,
                                reasons=best_reasons,
                                deterministic_lock=False,
                            )
                        )
            elif best_entity is not None:
                matches = acc.entity_matches[best_entity]
                match_count = len(matches)
                for row_idx, m in matches:
                    if len(all_cell_findings) < self.config.max_cell_findings:
                        all_cell_findings.append(
                            CellFinding(
                                row_index=row_idx,
                                column_name=st.name,
                                entity_type=best_entity,
                                confidence=m.confidence,
                                masked_value=m.masked_value,
                                tier=best_tier or m.tier,
                                reasons=m.reasons,
                                deterministic_lock=m.deterministic_lock,
                            )
                        )
            else:
                # Sparse deterministic PII in an otherwise non-PII structured column (e.g., 1 stray email/CC)
                sparse_entities: list[EntityType] = []
                for etype in (EntityType.EMAIL, EntityType.CREDIT_CARD, EntityType.US_SSN, EntityType.PHONE_NUMBER):
                    for row_idx, m in acc.entity_matches[etype]:
                        if m.deterministic_lock:
                            if etype not in sparse_entities:
                                sparse_entities.append(etype)
                            match_count += 1
                            if len(all_cell_findings) < self.config.max_cell_findings:
                                all_cell_findings.append(
                                    CellFinding(
                                        row_index=row_idx,
                                        column_name=st.name,
                                        entity_type=etype,
                                        confidence=m.confidence,
                                        masked_value=m.masked_value,
                                        tier=m.tier,
                                        reasons=[*m.reasons, "sparse_deterministic_hit"],
                                        deterministic_lock=True,
                                    )
                                )
                if sparse_entities:
                    column_summaries.append(
                        ColumnSummary(
                            column_name=st.name,
                            column_index=st.index,
                            detected_entities=sparse_entities,
                            primary_entity=None,
                            confidence=0.95,
                            match_count=match_count,
                            non_empty_count=st.non_empty_count,
                            match_ratio=round(match_count / st.non_empty_count, 4),
                            tier=DetectionTier.TIER_1_DETERMINISTIC,
                            reasons=["sparse_deterministic_pii_in_mixed_column"],
                            escalated_to_llm=escalated,
                            prompt_injection_suspected=acc.prompt_injection_suspected,
                        )
                    )
                    continue

            detected_list = [best_entity] if best_entity is not None else []
            column_summaries.append(
                ColumnSummary(
                    column_name=st.name,
                    column_index=st.index,
                    detected_entities=detected_list,
                    primary_entity=best_entity,
                    confidence=best_conf if best_entity else 0.0,
                    match_count=match_count,
                    non_empty_count=st.non_empty_count,
                    match_ratio=round(match_count / st.non_empty_count, 4)
                    if st.non_empty_count
                    else 0.0,
                    tier=best_tier if best_entity else None,
                    is_free_text=False,
                    reasons=best_reasons,
                    escalated_to_llm=escalated,
                    prompt_injection_suspected=acc.prompt_injection_suspected,
                )
            )

        pii_types_found = sorted(
            {et for col in column_summaries for et in col.detected_entities},
            key=lambda e: e.value,
        )
        elapsed_ms = (time.perf_counter() - start) * 1000
        rps = (total_rows / (elapsed_ms / 1000)) if elapsed_ms > 0 else 0.0

        return ScanReport(
            file_path=source_name,
            pii_types_found=pii_types_found,
            risk=compute_risk_summary(all_cell_findings),
            columns=column_summaries,
            cell_findings=all_cell_findings,
            security=security,
            metrics=ScanMetrics(
                total_rows=total_rows,
                total_columns=len(headers),
                elapsed_ms=round(elapsed_ms, 2),
                rows_per_second=round(rps, 1),
                estimated_llm_tokens=total_llm_tokens,
                estimated_llm_cost_usd=round(total_llm_cost, 6),
            ),
        )


def redact_csv(
    input_path: str | Path,
    output_path: str | Path,
    report: ScanReport,
) -> Path:
    """Write a redacted copy of input_path masking all detected PII cells."""
    in_path = Path(input_path)
    out_path = Path(output_path)

    # Index cell findings by (row_index, column_name)
    findings_by_cell: dict[tuple[int, str], list[CellFinding]] = defaultdict(list)
    for finding in report.cell_findings:
        findings_by_cell[(finding.row_index, finding.column_name)].append(finding)

    headers, chunks = iter_csv_chunks(in_path, chunk_size=5000)
    with out_path.open("w", encoding="utf-8", newline="") as out_f:
        writer = csv.writer(out_f)
        writer.writerow(headers)
        for chunk in chunks:
            for row_idx, row in chunk:
                new_row = list(row)
                for col_idx, col_name in enumerate(headers):
                    hits = findings_by_cell.get((row_idx, col_name))
                    if hits:
                        if len(hits) == 1:
                            new_row[col_idx] = hits[0].masked_value
                        else:
                            labels = ",".join(sorted({h.entity_type.value for h in hits}))
                            new_row[col_idx] = f"[REDACTED:{labels}]"
                writer.writerow(new_row)
    return out_path
