"""Descriptive scoring of the four shared Tiny development outcomes.

Inputs are decimal strings in development post-edit MSE units. The scorer is
pure. Its caller must verify the forecast receipts, freeze order, grants and
outcome identities before using scores in the study.
"""
from decimal import Decimal
from fractions import Fraction
import re

from .contracts import ContractError, require


CONDITIONS = ("residual", "dense")
RATES = ("0.001", "0.0005")
FAMILIES = ("fable", "kimi")
POLICIES = ("chronological", "dossier")


def _mse(value):
    require(isinstance(value, str) and len(value) <= 64 and
            re.fullmatch(r"[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,2})?", value),
            "Expected a finite nonnegative decimal MSE")
    return Fraction(Decimal(value))


def _arms(values):
    require(isinstance(values, dict) and set(values) == set(CONDITIONS), "Both updater conditions required")
    for row in values.values():
        require(isinstance(row, dict) and set(row) == set(RATES), "Both learning rates required")
    return {condition: {rate: _mse(values[condition][rate]) for rate in RATES} for condition in CONDITIONS}


def validate_forecast(session):
    """Validate one numerical submission before outcomes or other forecasts exist."""
    require(isinstance(session, dict) and set(session) == {"predictions", "choices"}, "Incomplete forecast")
    pred = _arms(session["predictions"])
    choices = session["choices"]
    require(isinstance(choices, dict) and set(choices) == set(CONDITIONS) and
            all(rate in RATES for rate in choices.values()), "Expected one registered choice per updater")
    return pred, choices.copy()


def _session_metrics(truth, forecast):
    predictions, choices = forecast if forecast is not None else (None, None)
    errors = {}
    regret = {}
    for condition in CONDITIONS:
        row = truth[condition]
        errors[condition] = {
            rate: abs(predictions[condition][rate] - observed)
            if predictions is not None and observed is not None else None
            for rate, observed in row.items()
        }
        regret[condition] = None
        if choices is not None and None not in row.values():
            regret[condition] = row[choices[condition]] - min(row.values())
    cells = [value for row in errors.values() for value in row.values()]
    mean = sum(cells) / len(cells) if None not in cells else None
    return dict(absolute_errors=errors, mean_absolute_error=mean, selection_regret=regret)


def score(outcomes, forecasts):
    """Return exact MAE and within-updater choice regret for each investigator.

    Every family/policy pair forecasts all four cells and chooses one learning
    rate per updater. Outcomes are supplied once and shared across all sessions.
    Tied-best choices have zero regret. Fractions preserve exact comparisons.
    """
    truth = _arms(outcomes)
    require(isinstance(forecasts, dict) and set(forecasts) == set(FAMILIES), "Both families required")
    scores = {}
    for family in FAMILIES:
        sessions = forecasts[family]
        require(isinstance(sessions, dict) and set(sessions) == set(POLICIES), "Both context policies required")
        scores[family] = {}
        for policy in POLICIES:
            scores[family][policy] = _session_metrics(truth, validate_forecast(sessions[policy]))
    return scores


def _registered_subset(values, keys):
    require(isinstance(values, dict) and set(values).issubset(keys),
            "Unexpected key or non-object in context study inputs")
    return values


def _difference(dossier, chronological):
    if isinstance(dossier, dict):
        return {key: _difference(value, chronological[key]) for key, value in dossier.items()}
    if dossier is None or chronological is None:
        return None
    return dossier - chronological


def study_report(outcomes, forecasts, *, assessment_refs=None, refusal_refs=None):
    """Describe complete or incomplete numerical evidence with exact Fraction values.

    Pass only verified outcome cells and committed forecasts. Omitted or null
    cells are unknown. Invalid forecast submissions are identified and withheld
    from scoring. Invalid measured values and unknown labels raise ContractError.
    Retain original submissions, outcome receipts and reasons for missing data
    separately. A null metric always means unknown, including paired differences.

    assessment_refs optionally maps family and policy to a list of retained
    assessor records. Their judgments on source support, prior predictions and
    limitations (including disagreement) stay in those records. Use refusal_refs
    to link explicit refusals in place of a numerical submission for a session.
    """
    _registered_subset(outcomes, CONDITIONS)
    _registered_subset(forecasts, FAMILIES)
    if assessment_refs is None:
        assessment_refs = {}
    _registered_subset(assessment_refs, FAMILIES)
    if refusal_refs is None:
        refusal_refs = {}
    _registered_subset(refusal_refs, FAMILIES)
    truth = {}
    for condition in CONDITIONS:
        row = _registered_subset(outcomes.get(condition, {}), RATES)
        truth[condition] = {
            rate: _mse(row[rate]) if row.get(rate) is not None else None for rate in RATES
        }
    missing = [(c, r) for c in CONDITIONS for r in RATES if truth[c][r] is None]
    complete = not missing
    sessions = {}
    differences = {}
    for family in FAMILIES:
        submitted = _registered_subset(forecasts.get(family, {}), POLICIES)
        assessments = _registered_subset(assessment_refs.get(family, {}), POLICIES)
        refusals = _registered_subset(refusal_refs.get(family, {}), POLICIES)
        pair = sessions[family] = {}
        for policy in POLICIES:
            raw = submitted.get(policy)
            forecast = None
            status = "missing"
            refusal_ref = refusals.get(policy)
            if policy in refusals:
                require(isinstance(refusal_ref, str) and refusal_ref.strip() and raw is None,
                        "Expected a retained refusal in place of a submitted forecast")
                status = "refused"
            elif raw is not None:
                try:
                    forecast = validate_forecast(raw)
                    status = "valid"
                except ContractError:
                    status = "invalid"
            if forecast is None:
                complete = False
            refs = assessments.get(policy, [])
            require(isinstance(refs, list) and all(isinstance(r, str) and r.strip() for r in refs),
                    "Expected a list of retained revision assessment references")
            pair[policy] = dict(forecast_status=status, refusal_ref=refusal_ref,
                                metrics=_session_metrics(truth, forecast), revision_assessment_refs=refs.copy())
        differences[family] = _difference(pair["dossier"]["metrics"], pair["chronological"]["metrics"])
    return dict(numerical_comparison_complete=complete, missing_outcomes=missing, sessions=sessions,
                dossier_minus_chronological=differences)
