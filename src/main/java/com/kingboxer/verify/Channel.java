package com.kingboxer.verify;

public enum Channel {
    WHATSAPP, SMS,
    /** Lets the service choose the first allowed step of the route (needs service V0.2). Only valid for a new verification. */
    AUTO;

    public String wire() { return name().toLowerCase(java.util.Locale.ROOT); }
}
