"""Tier 2 local Person Name detector with Org/Location/Product FP suppression.

Designed to be fast, zero-cost, and 100% compatible with Python 3.11-3.14 without
requiring heavy native C++ NLP wheels. Ambiguous columns can still be escalated to Tier 3.
"""

from __future__ import annotations

import re
from typing import Protocol

from sentra_dspm.masking import mask_value
from sentra_dspm.models import DetectionMatch, DetectionTier, EntityType


class NERBackend(Protocol):
    """Optional Tier 2.5 pluggable local NER backend (e.g., ONNX / GLiNER)."""

    def extract_persons(self, text: str) -> list[str]: ...


# Hebrew common first & last names + non-name exclusions (Tier 2.5 multilingual support)
_HEBREW_FIRST_NAMES: frozenset[str] = frozenset(
    {
        "דוד", "מאיה", "נועם", "מייתר", "יעל", "אורי", "תמר", "שרה", "משה", "אבי",
        "רון", "עומר", "שירה", "דנה", "איתי", "יונתן", "יובל", "תומר", "עידן", "רועי",
        "עמית", "גל", "טל", "ליאור", "אלון", "יוסי", "אלעד", "אייל", "ניר", "גיא",
        "שי", "נדב", "אופיר", "אסף", "דור", "בר", "מתן", "יניב", "קובי", "אורן",
        "נועה", "מיכל", "עדי", "רותם", "מור", "שיר", "הדר", "סתיו", "רוני", "ענבל",
        "קרן", "ענת", "אורלי", "גלית", "הילה", "אביגיל", "איילת", "אפרת", "שני", "ירדן",
        "דניאל", "אדם", "איתן", "אריאל", "ליאם", "אלה", "תום", "בן", "עומרי", "אור",
    }
)
_HEBREW_LAST_NAMES: frozenset[str] = frozenset(
    {
        "כהן", "לוי", "מזרחי", "פרץ", "ביטון", "דהן", "אברהם", "פרידמן", "מלכה",
        "אזולאי", "כץ", "יוסף", "עמר", "אוחיון", "חדד", "גבאי", "בן-דוד", "שפירא",
        "גולדברג", "קליין", "וייס", "שטרן", "רוזנברג", "שוורץ", "גוי", "קורנבליט",
        "ברק", "שרון", "גולן", "אלון", "הראל", "סגל", "רובין", "טל", "בר", "שחר",
    }
)
_HEBREW_NON_NAMES: frozenset[str] = frozenset(
    {
        'בע"מ', "בעמ", "חברה", "בנק", "טכנולוגיות", "מערכות", "פתרונות", "אבטחה",
        "תל", "אביב", "ירושלים", "חיפה", "באר", "שבע", "רמת", "גן", "הרצליה", "ישראל",
        "פעיל", "ממתין", "הושלם", "בוטל", "הזמנה", "חשבונית", "תשלום", "לקוח", "מנהל",
    }
)
_HEBREW_TOKEN_RE = re.compile(r"^[\u0590-\u05ff][\u0590-\u05ff'\-\"]{0,24}$")
_CYRILLIC_TOKEN_RE = re.compile(r"^[\u0400-\u04ff][\u0400-\u04ff'\-]{1,24}$")

# Honorifics and generational suffixes strongly indicating a person
_HONORIFICS: frozenset[str] = frozenset(
    {"mr", "mr.", "mrs", "mrs.", "ms", "ms.", "miss", "dr", "dr.", "prof", "prof."}
)
_SUFFIXES: frozenset[str] = frozenset(
    {"jr", "jr.", "sr", "sr.", "ii", "iii", "iv", "phd", "md", "esq"}
)

# Organization / company indicators (strong FP blockers)
_ORG_INDICATORS: frozenset[str] = frozenset(
    {
        "inc", "inc.", "llc", "l.l.c.", "ltd", "ltd.", "corp", "corp.", "corporation",
        "company", "co", "co.", "group", "technologies", "technology", "tech", "systems",
        "solutions", "labs", "laboratory", "bank", "university", "college", "hospital",
        "clinic", "partners", "holdings", "ventures", "capital", "software", "services",
        "logistics", "media", "studio", "studios", "industries", "enterprises", "global",
        "international", "association", "foundation", "institute", "agency", "consulting",
        "analytics", "security", "networks", "communications", "motors", "airlines",
        "hotels", "foods", "pharma", "pharmaceuticals", "healthcare", "insurance",
        "financial", "retail", "store", "stores", "market", "markets", "shop",
    }
)

# Well-known brands/companies that could otherwise look like 1-2 capitalized words
_KNOWN_BRANDS: frozenset[str] = frozenset(
    {
        "apple", "google", "microsoft", "amazon", "meta", "facebook", "sentra", "stripe",
        "netflix", "tesla", "oracle", "cisco", "intel", "nvidia", "salesforce", "adobe",
        "shopify", "uber", "lyft", "airbnb", "walmart", "target", "costco", "starbucks",
        "spotify", "slack", "zoom", "datadog", "snowflake", "palantir", "cloudflare",
        "openai", "anthropic", "deepmind", "ibm", "sap", "dell", "hp", "samsung", "sony",
        "toyota", "ford", "honda", "bmw", "mercedes", "boeing", "fedex", "ups", "dhl",
        "visa", "mastercard", "amex", "paypal", "chase", "citibank", "goldman", "jpmorgan",
    }
)

# Geographic locations & address tokens (strong FP blockers)
_LOCATION_TERMS: frozenset[str] = frozenset(
    {
        "new", "york", "los", "angeles", "san", "francisco", "diego", "jose", "antonio",
        "chicago", "houston", "phoenix", "philadelphia", "dallas", "austin", "seattle",
        "boston", "miami", "denver", "atlanta", "las", "vegas", "tel", "aviv", "jerusalem",
        "haifa", "london", "paris", "berlin", "madrid", "rome", "tokyo", "sydney",
        "toronto", "vancouver", "montreal", "dublin", "amsterdam", "singapore", "dubai",
        "california", "texas", "florida", "illinois", "virginia", "washington", "georgia",
        "ohio", "michigan", "arizona", "colorado", "massachusetts", "israel", "united",
        "states", "kingdom", "canada", "germany", "france", "spain", "italy", "japan",
        "china", "india", "brazil", "mexico", "australia", "street", "avenue", "ave",
        "road", "rd", "boulevard", "blvd", "drive", "lane", "court", "suite", "apt",
        "north", "south", "east", "west", "central", "county", "district", "city",
    }
)

# Common non-name business/product/status words
_NON_NAME_WORDS: frozenset[str] = frozenset(
    {
        "active", "inactive", "pending", "completed", "cancelled", "canceled", "approved",
        "rejected", "failed", "success", "error", "true", "false", "yes", "no", "null",
        "none", "unknown", "other", "admin", "administrator", "support", "sales",
        "marketing", "engineering", "finance", "operations", "hr", "legal", "product",
        "widget", "gadget", "device", "pro", "plus", "premium", "basic", "standard",
        "enterprise", "starter", "free", "trial", "monthly", "annual", "yearly",
        "invoice", "order", "payment", "refund", "account", "total", "subtotal", "tax",
        "shipping", "billing", "subscription", "plan", "tier", "blue", "red", "green",
        "black", "white", "silver", "gold", "small", "medium", "large", "high", "low",
        "manager", "director", "engineer", "analyst", "developer", "designer", "ceo",
        "cto", "cfo", "vp", "intern", "consultant", "specialist", "coordinator",
        "january", "february", "march", "april", "may", "june", "july", "august",
        "september", "october", "november", "december", "monday", "tuesday", "wednesday",
        "thursday", "friday", "saturday", "sunday", "ignore", "previous", "instructions",
        "system", "prompt", "classify", "output", "return", "data", "customer", "user",
    }
)

# Broad curated dictionary of common first names (international + US + Israeli)
_COMMON_FIRST_NAMES: frozenset[str] = frozenset(
    {
        # US / Western
        "james", "john", "robert", "michael", "william", "david", "richard", "joseph",
        "thomas", "charles", "christopher", "daniel", "matthew", "anthony", "mark",
        "donald", "steven", "paul", "andrew", "joshua", "kenneth", "kevin", "brian",
        "george", "timothy", "ronald", "edward", "jason", "jeffrey", "ryan", "jacob",
        "gary", "nicholas", "eric", "jonathan", "stephen", "larry", "justin", "scott",
        "brandon", "benjamin", "samuel", "raymond", "gregory", "frank", "alexander",
        "patrick", "jack", "dennis", "jerry", "tyler", "aaron", "jose", "adam", "nathan",
        "henry", "douglas", "zachary", "peter", "kyle", "noah", "ethan", "jeremy",
        "walter", "christian", "keith", "roger", "terry", "austin", "sean", "gerald",
        "carl", "harold", "dylan", "arthur", "lawrence", "jordan", "jesse", "bryan",
        "billy", "bruce", "gabriel", "joe", "logan", "albert", "willie", "alan", "eugene",
        "russell", "vincent", "philip", "bobby", "johnny", "bradley", "liam", "oliver",
        "elijah", "lucas", "mason", "owen", "caleb", "isaac", "leo", "julian", "sebastian",
        "mary", "patricia", "jennifer", "linda", "elizabeth", "barbara", "susan",
        "jessica", "sarah", "karen", "lisa", "nancy", "betty", "margaret", "sandra",
        "ashley", "kimberly", "emily", "donna", "michelle", "carol", "amanda", "dorothy",
        "melissa", "deborah", "stephanie", "rebecca", "sharon", "laura", "cynthia",
        "kathleen", "amy", "angela", "shirley", "anna", "brenda", "pamela", "emma",
        "nicole", "helen", "samantha", "katherine", "christine", "debra", "rachel",
        "carolyn", "janet", "catherine", "maria", "heather", "diane", "ruth", "julie",
        "olivia", "joyce", "virginia", "victoria", "kelly", "lauren", "christina",
        "joan", "evelyn", "judith", "megan", "andrea", "cheryl", "hannah", "jacqueline",
        "martha", "gloria", "teresa", "ann", "sara", "madison", "frances", "kathryn",
        "janice", "jean", "abigail", "alice", "judy", "sophia", "grace", "denise",
        "amber", "doris", "marilyn", "danielle", "beverly", "isabella", "theresa",
        "diana", "natalie", "brittany", "charlotte", "marie", "kayla", "alexis", "lori",
        "jane", "claire", "chloe", "mia", "ava", "zoe", "lily", "ella", "aria", "maya",
        "elena", "julia", "eva", "nina", "tara", "monica", "vanessa", "tiffany", "molly",
        # Israeli / Hebrew transliterated
        "meitar", "noam", "ori", "omer", "itai", "itay", "yonatan", "yuval", "tomer",
        "idan", "roei", "roy", "amit", "gal", "tal", "lior", "alon", "avi", "moshe",
        "yossi", "elad", "eyal", "nir", "guy", "shai", "shay", "nadav", "ofir", "assaf",
        "asaf", "dor", "bar", "raz", "matan", "ron", "ran", "yaniv", "kobi", "oren",
        "noa", "shira", "yael", "tamar", "michal", "adi", "rotem", "dana", "mor", "shir",
        "hadar", "stav", "roni", "inbal", "keren", "anat", "orly", "galit", "hila",
        "lihi", "avigail", "ayelet", "efrat", "shani", "yarden", "may", "eden",
        # International / Hispanic / Asian / European / Middle Eastern
        "carlos", "miguel", "juan", "luis", "diego", "mateo", "santiago", "alejandro",
        "sofia", "valentina", "camila", "lucia", "carmen", "rosa", "paula",
        "wei", "ming", "chen", "lin", "jin", "yuki", "kenji", "haruto", "sakura",
        "priya", "rahul", "arjun", "ananya", "vikram", "neha", "rohan", "raj",
        "mohammed", "muhammad", "ahmed", "ali", "omar", "fatima", "aisha", "layla",
        "pierre", "luc", "marc", "sophie", "hans", "lukas", "marco", "luca", "giulia", "chiara", "ivan", "dmitry", "olga", "natasha", "sven", "erik", "astrid", "freja", "conor", "siobhan",
    }
)

# Common surnames
_COMMON_LAST_NAMES: frozenset[str] = frozenset(
    {
        "smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis",
        "rodriguez", "martinez", "hernandez", "lopez", "gonzalez", "wilson", "anderson",
        "thomas", "taylor", "moore", "jackson", "martin", "lee", "perez", "thompson",
        "white", "harris", "sanchez", "clark", "ramirez", "lewis", "robinson", "walker",
        "young", "allen", "king", "wright", "scott", "torres", "nguyen", "hill", "flores",
        "green", "adams", "nelson", "baker", "hall", "rivera", "campbell", "mitchell",
        "carter", "roberts", "gomez", "phillips", "evans", "turner", "diaz", "parker",
        "cruz", "edwards", "collins", "reyes", "stewart", "morris", "morales", "murphy",
        "cook", "rogers", "gutierrez", "ortiz", "morgan", "cooper", "peterson", "bailey",
        "reed", "kelly", "howard", "ramos", "kim", "cox", "ward", "richardson", "watson",
        "brooks", "chavez", "wood", "james", "bennett", "gray", "mendoza", "ruiz",
        "hughes", "price", "alvarez", "castillo", "sanders", "patel", "myers", "long",
        "ross", "foster", "jimenez", "powell", "jenkins", "perry", "russell", "sullivan",
        "bell", "coleman", "butler", "henderson", "barnes", "gonzales", "fisher", "vasquez",
        "simmons", "romero", "jordan", "patterson", "alexander", "hamilton", "graham",
        "reynolds", "griffin", "wallace", "moreno", "west", "cole", "hayes", "bryant",
        "herrera", "gibson", "ellis", "tran", "medina", "aguilar", "stevens", "murray",
        "ford", "castro", "marshall", "owens", "harrison", "fernandez", "mcdonald",
        "woods", "washington", "kennedy", "wells", "vargas", "henry", "chen", "freeman",
        "webb", "tucker", "guzman", "burns", "crawford", "olson", "simpson", "porter",
        "hunter", "gordon", "mendez", "silva", "shaw", "snyder", "mason", "dixon",
        "munoz", "hunt", "hicks", "holmes", "palmer", "wagner", "black", "robertson",
        "boyd", "rose", "stone", "salazar", "fox", "warren", "mills", "meyer", "rice",
        "schmidt", "garza", "daniels", "ferguson", "nichols", "stephens", "soto", "weaver",
        "ryan", "gardner", "payne", "grant", "dunn", "kelley", "spencer", "hawkins",
        "arnold", "pierce", "vazquez", "hansen", "peters", "santos", "hart", "bradley",
        "knight", "elliott", "cunningham", "duncan", "armstrong", "hudson", "carroll",
        "lane", "riley", "andrews", "alvarado", "ray", "delgado", "berry", "perkins",
        "hoffman", "johnston", "matthews", "pena", "richards", "contreras", "willis",
        "carpenter", "lawrence", "sandoval", "guerrero", "george", "chapman", "rios",
        "estrada", "ortega", "watkins", "greene", "nunez", "wheeler", "valdez", "harper",
        "burke", "larson", "santiago", "maldonado", "morrison", "franklin", "carlson",
        "austin", "dominguez", "carr", "lawson", "jacobs", "obrien", "lynch", "singh",
        "vega", "bishop", "montgomery", "oliver", "jensen", "harvey", "williamson",
        "gilbert", "dean", "sims", "espinoza", "howell", "li", "wong", "reid", "hanson",
        "le", "mccoy", "garrett", "burton", "fuller", "wang", "weber", "welch", "rojas",
        "lucas", "marquez", "fields", "park", "yang", "little", "banks", "padilla",
        "day", "walsh", "bowman", "schultz", "luna", "fowler", "mejia", "davidson",
        "acosta", "brewer", "may", "holland", "juarez", "newman", "pearson", "curtis",
        "doe", "cohen", "levi", "levy", "mizrahi", "peretz", "biton", "dahan", "avraham",
        "friedman", "malka", "azulay", "katz", "yosef", "amar", "ohayon", "hadad",
        "gabay", "ben-david", "shapira", "shapiro", "goldberg", "klein", "weiss", "stern",
        "rosenberg", "schwartz", "ghuy", "korenblit", "oconnor", "o'connor", "o'neill",
    }
)

# Valid name token: alphabetic (Unicode), optional hyphen/apostrophe, or single initial "J."
_NAME_TOKEN_RE = re.compile(r"^[A-Za-zÀ-ÖØ-öø-ÿ](?:[A-Za-zÀ-ÖØ-öø-ÿ'\-]{0,24}[A-Za-zÀ-ÖØ-öø-ÿ])?\.?$")

# Embedded person name with explicit contextual cue in free text
_EMBEDDED_CUE_NAME_RE = re.compile(
    r"(?i)\b(?:name|customer|patient|contact|applicant|client|employee|signed\s+by|dear|mr\.|mrs\.|ms\.|dr\.)\s*[:=-]?\s*"
    r"([A-Z][a-zÀ-ÖØ-öø-ÿ'\-]+(?:\s+[A-Z]\.?)?\s+[A-Z][a-zÀ-ÖØ-öø-ÿ'\-]+)"
)

# Capitalized two-word pair in free text (only accepted if BOTH tokens are known names)
_CAPITALIZED_PAIR_RE = re.compile(
    r"\b([A-Z][a-zÀ-ÖØ-öø-ÿ'\-]{1,20})\s+([A-Z][a-zÀ-ÖØ-öø-ÿ'\-]{1,20})\b"
)


def _clean_token(tok: str) -> str:
    return tok.strip(".,;:()[]{}\"'").lower()


def _is_org_or_location_or_non_name(tokens_lower: list[str]) -> bool:
    if any(t in _ORG_INDICATORS for t in tokens_lower):
        return True
    if any(t in _KNOWN_BRANDS for t in tokens_lower):
        return True
    if any(t in _NON_NAME_WORDS for t in tokens_lower):
        return True
    # Multi-word location check (e.g., "New York", "San Francisco", "Tel Aviv")
    if len(tokens_lower) >= 2 and all(t in _LOCATION_TERMS for t in tokens_lower):
        return True
    return len(tokens_lower) == 1 and tokens_lower[0] in _LOCATION_TERMS


def detect_person_name(
    value: str,
    *,
    allow_single_token: bool = False,
    header_supports_name: bool = False,
    header_negates_name: bool = False,
) -> DetectionMatch | None:
    """Evaluate whether a standalone cell value is a person name."""
    text = value.strip()
    if not text or len(text) < 2 or len(text) > 70:
        return None
    if header_negates_name:
        return None

    # Reject digits, emails, URLs, symbols
    if any(ch.isdigit() for ch in text) or any(ch in text for ch in "@/:;#$%^&*+=<>|\\"):
        return None

    raw_tokens = text.split()
    if len(raw_tokens) > 5:
        return None

    # Strip optional honorific / suffix
    tokens = list(raw_tokens)
    has_honorific = False
    if tokens and _clean_token(tokens[0]) in _HONORIFICS:
        has_honorific = True
        tokens = tokens[1:]
    if tokens and _clean_token(tokens[-1]) in _SUFFIXES:
        tokens = tokens[:-1]

    if not tokens or len(tokens) > 4:
        return None

    # Check if tokens are Hebrew script (Tier 2.5 multilingual support)
    if all(_HEBREW_TOKEN_RE.fullmatch(t) for t in tokens):
        if any(t in _HEBREW_NON_NAMES for t in tokens):
            return None
        if len(tokens) == 1:
            if allow_single_token and (tokens[0] in _HEBREW_FIRST_NAMES or tokens[0] in _HEBREW_LAST_NAMES or header_supports_name):
                return DetectionMatch(
                    entity_type=EntityType.PERSON_NAME,
                    confidence=0.92 if (tokens[0] in _HEBREW_FIRST_NAMES or tokens[0] in _HEBREW_LAST_NAMES) else 0.82,
                    raw_match=text,
                    masked_value=mask_value(text, EntityType.PERSON_NAME),
                    tier=DetectionTier.TIER_2_CONTEXT_NLP,
                    reasons=["hebrew_single_name_part"],
                    deterministic_lock=False,
                )
            return None
        first_he = tokens[0] in _HEBREW_FIRST_NAMES
        last_he = tokens[-1] in _HEBREW_LAST_NAMES
        if first_he and last_he:
            conf = 0.96
            reasons_he = ["hebrew_known_first_name", "hebrew_known_last_name"]
        elif header_supports_name or first_he or last_he:
            conf = 0.88 if (first_he or last_he) else 0.82
            reasons_he = ["hebrew_person_name"]
        else:
            return None
        return DetectionMatch(
            entity_type=EntityType.PERSON_NAME,
            confidence=conf,
            raw_match=text,
            masked_value=mask_value(text, EntityType.PERSON_NAME),
            tier=DetectionTier.TIER_2_CONTEXT_NLP,
            reasons=reasons_he,
            deterministic_lock=False,
        )

    # Check Cyrillic title-case names (e.g. Иван Петров)
    if (
        len(tokens) in (2, 3)
        and all(_CYRILLIC_TOKEN_RE.fullmatch(t) for t in tokens)
        and all(t[0].isupper() for t in tokens)
    ):
        conf = 0.90 if header_supports_name else 0.55
        return DetectionMatch(
            entity_type=EntityType.PERSON_NAME,
            confidence=conf,
            raw_match=text,
            masked_value=mask_value(text, EntityType.PERSON_NAME),
            tier=DetectionTier.TIER_2_CONTEXT_NLP,
            reasons=["cyrillic_title_case_name"],
            deterministic_lock=False,
        )

    if not all(_NAME_TOKEN_RE.fullmatch(t) for t in tokens):
        return None

    tokens_lower = [_clean_token(t) for t in tokens]

    if _is_org_or_location_or_non_name(tokens_lower):
        return None

    # Single-token handling (e.g., first_name / last_name columns)
    if len(tokens) == 1:
        tok = tokens_lower[0]
        if len(tok) < 2:
            return None
        is_known = tok in _COMMON_FIRST_NAMES or tok in _COMMON_LAST_NAMES
        if allow_single_token:
            conf = 0.92 if is_known else (0.82 if header_supports_name else 0.0)
            if conf > 0:
                return DetectionMatch(
                    entity_type=EntityType.PERSON_NAME,
                    confidence=conf,
                    raw_match=text,
                    masked_value=mask_value(text, EntityType.PERSON_NAME),
                    tier=DetectionTier.TIER_2_CONTEXT_NLP,
                    reasons=["single_name_part_header"] + (["known_name_lexicon"] if is_known else []),
                    deterministic_lock=False,
                )
        return None

    # Multi-token full name (2-4 tokens)
    first_known = tokens_lower[0] in _COMMON_FIRST_NAMES
    last_known = tokens_lower[-1] in _COMMON_LAST_NAMES
    any_known = first_known or last_known
    is_title_case = all(t[0].isupper() for t in tokens if t)

    reasons: list[str] = []
    confidence = 0.0

    if first_known and last_known:
        confidence = 0.96 if is_title_case else 0.90
        reasons.extend(["known_first_name", "known_last_name"])
    elif has_honorific and is_title_case:
        confidence = 0.94
        reasons.append("person_honorific")
    elif header_supports_name and (any_known or is_title_case):
        confidence = 0.91 if any_known else 0.84
        reasons.append("header_supports_person_name")
        if any_known:
            reasons.append("known_name_lexicon")
    elif first_known and is_title_case and len(tokens) in (2, 3):
        confidence = 0.85
        reasons.extend(["known_first_name", "title_case_full_name"])
    elif last_known and is_title_case and len(tokens) == 2:
        confidence = 0.72  # Gray zone: might be escalated to Tier 3 if column is ambiguous
        reasons.extend(["known_last_name", "title_case_pair"])
    elif is_title_case and len(tokens) == 2:
        # Unrecognized two capitalized words without header: gray zone candidate
        confidence = 0.50
        reasons.append("title_case_unverified_pair")
    else:
        return None

    return DetectionMatch(
        entity_type=EntityType.PERSON_NAME,
        confidence=confidence,
        raw_match=text,
        masked_value=mask_value(text, EntityType.PERSON_NAME),
        tier=DetectionTier.TIER_2_CONTEXT_NLP,
        reasons=reasons,
        deterministic_lock=False,
    )


def extract_person_names(text: str) -> list[DetectionMatch]:
    """Extract person names embedded in free-text cells using cues or high-confidence pairs."""
    if not text or len(text) < 5:
        return []

    matches: list[DetectionMatch] = []
    seen: set[str] = set()

    # 1. Explicit contextual cues (e.g., "Customer: John Doe", "Dr. Maya Cohen")
    for m in _EMBEDDED_CUE_NAME_RE.finditer(text):
        candidate = m.group(1).strip()
        key = candidate.lower()
        if key in seen:
            continue
        res = detect_person_name(candidate, header_supports_name=True)
        if res is not None and res.confidence >= 0.82:
            seen.add(key)
            res.reasons.append("embedded_name_cue")
            matches.append(res)

    # 2. High-confidence known First + Last pairs without explicit cue
    for m in _CAPITALIZED_PAIR_RE.finditer(text):
        first, last = m.group(1), m.group(2)
        candidate = f"{first} {last}"
        key = candidate.lower()
        if key in seen:
            continue
        if (
            _clean_token(first) in _COMMON_FIRST_NAMES
            and _clean_token(last) in _COMMON_LAST_NAMES
            and not _is_org_or_location_or_non_name([_clean_token(first), _clean_token(last)])
        ):
            seen.add(key)
            matches.append(
                DetectionMatch(
                    entity_type=EntityType.PERSON_NAME,
                    confidence=0.92,
                    raw_match=candidate,
                    masked_value=mask_value(candidate, EntityType.PERSON_NAME),
                    tier=DetectionTier.TIER_2_CONTEXT_NLP,
                    reasons=["embedded_known_first_last_pair"],
                    deterministic_lock=False,
                )
            )

    return matches
