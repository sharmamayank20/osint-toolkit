"""
Phone number reconnaissance module.
Uses Google's libphonenumber (via the phonenumbers pip package) for
offline, no-API-key lookups: validity, country/region, number type
(mobile/fixed-line/VoIP), timezone(s), and formatting.

Note on "carrier": this returns the carrier the number block was
originally assigned to, from a static offline database. It is NOT a
live lookup — if a number has been ported to another carrier, this
will still show the original assignment. Real-time carrier lookups
require a paid API (e.g. Twilio Lookup); we're upfront about that
limitation in the UI rather than presenting it as live data.
"""
import phonenumbers
from phonenumbers import geocoder, carrier as carrier_lookup, timezone as tz_lookup, PhoneNumberType

TYPE_LABELS = {
    PhoneNumberType.FIXED_LINE: "Fixed line",
    PhoneNumberType.MOBILE: "Mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed line or mobile",
    PhoneNumberType.TOLL_FREE: "Toll-free",
    PhoneNumberType.PREMIUM_RATE: "Premium rate",
    PhoneNumberType.SHARED_COST: "Shared cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "Personal number",
    PhoneNumberType.PAGER: "Pager",
    PhoneNumberType.UAN: "UAN",
    PhoneNumberType.VOICEMAIL: "Voicemail",
    PhoneNumberType.UNKNOWN: "Unknown",
}


def run_phone_recon(raw_number: str) -> dict:
    try:
        parsed = phonenumbers.parse(raw_number, None)
    except phonenumbers.NumberParseException as e:
        return {"error": f"Could not parse number: {e}. Include the country code, e.g. +1 555 123 4567."}

    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)

    region = geocoder.description_for_number(parsed, "en") or "Unknown"
    carrier_name = carrier_lookup.name_for_number(parsed, "en") or "Not available"
    timezones = list(tz_lookup.time_zones_for_number(parsed))
    number_type = phonenumbers.number_type(parsed)

    return {
        "input": raw_number,
        "valid": valid,
        "possible": possible,
        "e164_format": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        "international_format": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "country_code": f"+{parsed.country_code}",
        "region": region,
        "carrier": carrier_name,
        "line_type": TYPE_LABELS.get(number_type, "Unknown"),
        "timezones": timezones,
    }
