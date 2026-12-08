"""Android permission classification used by PERMISSION_REVIEW.

Runtime ("dangerous") permissions per the Android permissions reference, plus
special/high-risk permissions. Kept as data so it can be reviewed and updated.
"""
from __future__ import annotations

P = "android.permission."

DANGEROUS: dict[str, str] = {
    P + "READ_CALENDAR": "calendar", P + "WRITE_CALENDAR": "calendar",
    P + "CAMERA": "camera",
    P + "READ_CONTACTS": "contacts", P + "WRITE_CONTACTS": "contacts", P + "GET_ACCOUNTS": "contacts",
    P + "ACCESS_FINE_LOCATION": "location", P + "ACCESS_COARSE_LOCATION": "location",
    P + "ACCESS_BACKGROUND_LOCATION": "location",
    P + "RECORD_AUDIO": "microphone",
    P + "READ_PHONE_STATE": "phone", P + "READ_PHONE_NUMBERS": "phone", P + "CALL_PHONE": "phone",
    P + "ANSWER_PHONE_CALLS": "phone", P + "READ_CALL_LOG": "call_log", P + "WRITE_CALL_LOG": "call_log",
    P + "PROCESS_OUTGOING_CALLS": "call_log", P + "ADD_VOICEMAIL": "phone", P + "USE_SIP": "phone",
    P + "BODY_SENSORS": "sensors", P + "BODY_SENSORS_BACKGROUND": "sensors",
    P + "ACTIVITY_RECOGNITION": "activity",
    P + "SEND_SMS": "sms", P + "RECEIVE_SMS": "sms", P + "READ_SMS": "sms",
    P + "RECEIVE_WAP_PUSH": "sms", P + "RECEIVE_MMS": "sms",
    P + "READ_EXTERNAL_STORAGE": "storage", P + "WRITE_EXTERNAL_STORAGE": "storage",
    P + "READ_MEDIA_IMAGES": "media", P + "READ_MEDIA_VIDEO": "media", P + "READ_MEDIA_AUDIO": "media",
    P + "READ_MEDIA_VISUAL_USER_SELECTED": "media", P + "ACCESS_MEDIA_LOCATION": "media",
    P + "BLUETOOTH_CONNECT": "nearby_devices", P + "BLUETOOTH_SCAN": "nearby_devices",
    P + "BLUETOOTH_ADVERTISE": "nearby_devices", P + "NEARBY_WIFI_DEVICES": "nearby_devices",
    P + "UWB_RANGING": "nearby_devices", P + "POST_NOTIFICATIONS": "notifications",
}

# Special or especially privacy-relevant permissions: reviewed at medium severity.
HIGH_RISK: dict[str, str] = {
    P + "READ_SMS": "Reads SMS messages, which often contain one-time passcodes.",
    P + "RECEIVE_SMS": "Receives SMS messages, which often contain one-time passcodes.",
    P + "SEND_SMS": "Can send SMS messages, possibly at a cost to the user.",
    P + "READ_CALL_LOG": "Reads the call history.",
    P + "PROCESS_OUTGOING_CALLS": "Observes outgoing calls.",
    P + "ACCESS_BACKGROUND_LOCATION": "Accesses location while the app is not in use.",
    P + "MANAGE_EXTERNAL_STORAGE": "Grants broad access to all shared storage.",
    P + "REQUEST_INSTALL_PACKAGES": "Allows the app to request installation of other packages.",
    P + "SYSTEM_ALERT_WINDOW": "Allows drawing over other apps (overlay attacks).",
    P + "QUERY_ALL_PACKAGES": "Reveals the full list of installed apps.",
    P + "READ_CONTACTS": "Reads the user's contacts.",
    P + "RECORD_AUDIO": "Records audio from the microphone.",
    P + "WRITE_SETTINGS": "Modifies system settings.",
    P + "READ_PHONE_STATE": "Reads phone state and identifiers.",
}
SPECIAL = {P + "MANAGE_EXTERNAL_STORAGE", P + "REQUEST_INSTALL_PACKAGES", P + "SYSTEM_ALERT_WINDOW",
           P + "QUERY_ALL_PACKAGES", P + "WRITE_SETTINGS"}

# Permissions that only the system can hold: a component protected by one of these
# cannot be reached by ordinary third-party apps.
SYSTEM_ONLY_PREFIXES = (P + "BIND_",)
SYSTEM_ONLY = {P + "DUMP", P + "INSTALL_PACKAGES", P + "DELETE_PACKAGES", P + "REBOOT",
               P + "BROADCAST_SMS", P + "BROADCAST_WAP_PUSH", P + "STATUS_BAR_SERVICE",
               P + "MANAGE_DOCUMENTS", "com.google.android.c2dm.permission.SEND",
               P + "PACKAGE_USAGE_STATS"}

# Broadcasts only the system may send: receivers limited to these are not reachable by apps.
PROTECTED_BROADCASTS = {
    "android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
    "android.intent.action.MY_PACKAGE_REPLACED", "android.intent.action.PACKAGE_ADDED",
    "android.intent.action.PACKAGE_REMOVED", "android.intent.action.PACKAGE_REPLACED",
    "android.intent.action.TIMEZONE_CHANGED", "android.intent.action.TIME_SET",
    "android.intent.action.LOCALE_CHANGED", "android.intent.action.ACTION_POWER_CONNECTED",
    "android.intent.action.ACTION_POWER_DISCONNECTED", "android.intent.action.BATTERY_LOW",
    "android.intent.action.SCREEN_ON", "android.intent.action.SCREEN_OFF",
    "android.net.conn.CONNECTIVITY_CHANGE", "android.intent.action.USER_PRESENT",
}


def is_system_only(permission: str | None) -> bool:
    return bool(permission) and (permission in SYSTEM_ONLY or permission.startswith(SYSTEM_ONLY_PREFIXES))
