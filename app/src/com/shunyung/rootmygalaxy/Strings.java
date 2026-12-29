/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Resource-backed UI strings that follow the in-app language setting.
 */

package com.shunyung.rootmygalaxy;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;

import java.util.Locale;

final class Strings {
    static final String PREFS = "rootmygalaxy";
    private static final String PREF_LANG = "lang";
    // One localized context per language; building one on every lookup is
    // wasteful (applyLanguage alone resolves more than a dozen strings).
    private static volatile Context enContext;
    private static volatile Context zhContext;

    private Strings() {
    }

    static String lang(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String lang = prefs.getString(PREF_LANG, "en");
        return "zh".equals(lang) ? "zh" : "en";
    }

    static void saveLang(Context context, String lang) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString(PREF_LANG, "zh".equals(lang) ? "zh" : "en").apply();
    }

    static String get(Context context, int resId, Object... args) {
        Context localized = localizedContext(context);
        return args.length == 0 ? localized.getString(resId)
                : localized.getString(resId, args);
    }

    private static Context localizedContext(Context context) {
        boolean zh = "zh".equals(lang(context));
        Context cached = zh ? zhContext : enContext;
        if (cached != null)
            return cached;
        Configuration config = new Configuration(
                context.getResources().getConfiguration());
        config.setLocale(Locale.forLanguageTag(zh ? "zh-TW" : "en"));
        Context base = context.getApplicationContext();
        if (base == null)
            base = context;
        cached = base.createConfigurationContext(config);
        if (zh)
            zhContext = cached;
        else
            enContext = cached;
        return cached;
    }
}
