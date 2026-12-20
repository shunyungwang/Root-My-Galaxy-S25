/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Based on the CVE-2026-98260 app by woshigenm <woshigenm@gmail.com>.
 * Redesigned UI, bilingual UI, one-tap flow and multi-SU-manager support by
 * Shunyung Wang, 2026.
 */

package com.shunyung.rootmygalaxy;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.widget.AbsListView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuBinderWrapper;

public class MainActivity extends Activity {
    private static final String TAG = "RootMyGalaxy";
    private static final String APP_NAME = "Root My Galaxy";
    private static final String VERSION = "2.0.0";
    private static final String AUTHOR = "Shunyung Wang";
    private static final String REPO = "Root-My-Galaxy-S25";
    private static final String WORK = "/data/local/tmp/cve98260";
    private static final String PREFS = "rootmygalaxy";
    private static final String PREF_LANG = "lang";
    private static final String PREF_EXPLOIT = "exploit";
    private static final String PREF_MANAGER_98260 = "manager_98260";
    private static final String PREF_MANAGER_99491 = "manager_99491";
    private static final String[] BASE_ASSETS = {
            "magicroot", "run.sh", "profile_env.sh", "clean.sh", "root_stage.sh",
            "boot-info.txt"
    };
    private static final String[] EXPLOIT_MODES = {"98260", "99491"};
    private static final String[] MANAGER_NAMES = {
            "",
            "KernelSU v3.3.1",
            "KernelSU v3.3.2",
            "KernelSU Next v3.4.2",
            "BakaSU / ReSukiSU v4.2.0-rc3",
    };
    private static final String[] MANAGER_PKGS = {
            "auto",
            "me.weishu.kernelsu",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
    };
    // Variants for each row above (.pr builds, old packages, alias packages).
    private static final String[][] MANAGER_VARIANTS = {
            {"me.weishu.kernelsu", "me.weishu.kernelsu.pr"},
            {"com.rifsxd.ksunext", "com.rifsxd.ksunext.pr"},
            {"com.resukisu.resukisu", "com.resukisu.resukisu.pr", "org.bakasu.bakasu"},
    };
    private static final String[] MANAGER_ALIASES = {
            "me.weishu.kernelsu", "me.weishu.kernelsu.pr",
            "com.rifsxd.ksunext", "com.rifsxd.ksunext.pr",
            "com.resukisu.resukisu", "com.resukisu.resukisu.pr", "org.bakasu.bakasu",
    };
    // CVE-2026-99491 supports the same three managers as 98260 plus the
    // OneSU build (same package as KernelSU, distinguished by its version).
    private static final String[] MANAGER_NAMES_99491 = {
            "",
            "OneSU v3.3.1",
            "KernelSU v3.3.1",
            "KernelSU v3.3.2",
            "KernelSU Next v3.4.2",
            "BakaSU / ReSukiSU v4.2.0-rc3",
    };
    private static final String[] MANAGER_PKGS_99491 = {
            "auto",
            "me.weishu.kernelsu",
            "me.weishu.kernelsu",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
    };
    private static final String[] FLAVORS_99491 = {
            "auto", "onesu", "ksu", "ksu332", "ksun", "rsksu",
    };
    private static final int REQ_SHIZUKU = 1001;
    private static final int MAX_UI_LINES = 600;
    private static final ThreadLocal<SimpleDateFormat> TS = ThreadLocal.withInitial(
            () -> new SimpleDateFormat("HH:mm:ss", Locale.US));

    // Palette — dark neutral.
    private static final int BG = 0xFF0D1014;
    private static final int SURFACE = 0xFF161A21;
    private static final int SURFACE_ALT = 0xFF1D232C;
    private static final int INK = 0xFFECEFF4;
    private static final int MUTED = 0xFF8B95A3;
    private static final int HAIRLINE = 0xFF2A313C;
    private static final int SUCCESS = 0xFF4CC38A;
    private static final int WARN = 0xFFE5B567;
    private static final int ERROR = 0xFFF07167;
    private static final int ACCENT = 0xFF8BB8F8;
    private static final int BTN_TEXT = 0xFF0D1014;
    private static final int LOG_BG = 0xFF090B0F;
    private static final int LOG_DIM = 0xFF7E8896;
    private static final int LOG_TEXT = 0xFFD8DEE7;
    private static final int LOG_HIGHLIGHT = 0xFF9CC3FF;
    private static final int LOG_SUCCESS = 0xFF6FD3A0;
    private static final int LOG_ERROR = 0xFFFF8B80;

    private String lang = "zh";
    private String runningKernel = "?";
    private KernelProfiles profiles;
    private String profilesError;
    private KernelProfiles.Profile activeProfile;
    private ListView logList;
    private LogAdapter logAdapter;
    private final ArrayList<String> logLines = new ArrayList<>();
    private final ArrayList<String> pendingLogs = new ArrayList<>();
    private boolean logFlushPosted;
    private Button runButton;
    private Button cleanButton;
    private Button exportButton;
    private TextView langButton;
    private TextView subtitleView;
    private TextView bylineView;
    private TextView statusTitleView;
    private TextView kernelView;
    private TextView rootLabelView;
    private TextView rootStatusView;
    private TextView shizukuStatusView;
    private final AtomicBoolean rootCheckInFlight = new AtomicBoolean();
    private TextView exploitLabelView;
    private Spinner exploitSpinner;
    private ExploitAdapter exploitAdapter;
    private TextView managerLabelView;
    private TextView logTitleView;
    private TextView copyView;
    private Spinner managerSpinner;
    private ManagerAdapter managerAdapter;
    private int manager98260Pos;
    private int manager99491Pos;
    private boolean pendingOneClick;
    private final Shizuku.OnRequestPermissionResultListener permissionListener =
            (request, result) -> {
                log(t("Shizuku 權限結果=", "Shizuku permission result=") + result);
                if (result == PackageManager.PERMISSION_GRANTED) {
                    if (pendingOneClick) {
                        pendingOneClick = false;
                        startOneClickThread();
                    }
                    refreshShizukuStatus();
                    checkRootStatus();
                } else {
                    refreshShizukuStatus();
                }
            };

    private boolean zh() {
        return !"en".equals(lang);
    }

    private String t(String zhText, String enText) {
        return zh() ? zhText : enText;
    }

    @Override
    @SuppressWarnings("deprecation")
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        lang = getSharedPreferences(PREFS, MODE_PRIVATE).getString(PREF_LANG, "en");
        if (!"zh".equals(lang))
            lang = "en";
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
            v.setPadding(bars.left + dp(18), bars.top + dp(16),
                    bars.right + dp(18), bars.bottom + dp(12));
            return insets;
        });

        // ---------- Header ----------
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setOnClickListener(v -> showAbout());

        ImageView icon = new ImageView(this);
        icon.setImageDrawable(getApplicationInfo().loadIcon(getPackageManager()));
        int iconSize = dp(42);
        header.addView(icon, new LinearLayout.LayoutParams(iconSize, iconSize));

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(12), 0, dp(8), 0);
        TextView title = new TextView(this);
        title.setText(APP_NAME);
        title.setTextColor(INK);
        title.setTextSize(22f);
        title.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        title.setIncludeFontPadding(false);
        titles.addView(title);

        subtitleView = new TextView(this);
        subtitleView.setTextColor(MUTED);
        subtitleView.setTextSize(11.5f);
        subtitleView.setPadding(0, dp(4), 0, 0);
        titles.addView(subtitleView);

        bylineView = new TextView(this);
        bylineView.setTextColor(MUTED);
        bylineView.setTextSize(11.5f);
        bylineView.setPadding(0, dp(2), 0, 0);
        titles.addView(bylineView);
        header.addView(titles, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        langButton = new TextView(this);
        langButton.setTextSize(12f);
        langButton.setTextColor(INK);
        langButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        langButton.setGravity(Gravity.CENTER);
        langButton.setPadding(dp(12), dp(8), dp(12), dp(8));
        langButton.setBackground(rounded(SURFACE, 8, HAIRLINE, 1));
        langButton.setOnClickListener(v -> toggleLanguage());
        header.addView(langButton);
        root.addView(header);

        // ---------- Status ----------
        LinearLayout statusCard = new LinearLayout(this);
        statusCard.setOrientation(LinearLayout.VERTICAL);
        statusCard.setBackground(rounded(SURFACE, 12, HAIRLINE, 1));
        statusCard.setPadding(dp(14), dp(14), dp(14), dp(14));
        LinearLayout.LayoutParams cardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardLp.topMargin = dp(16);
        root.addView(statusCard, cardLp);

        runningKernel = System.getProperty("os.version", "?");
        try {
            profiles = KernelProfiles.load(getAssets());
            profilesError = null;
        } catch (KernelProfiles.ProfileException e) {
            profiles = null;
            profilesError = e.getMessage();
        }
        activeProfile = profiles == null ? null : profiles.selectByRelease(runningKernel);

        LinearLayout statusRow = new LinearLayout(this);
        statusRow.setOrientation(LinearLayout.HORIZONTAL);
        statusRow.setGravity(Gravity.CENTER_VERTICAL);
        View dot = new View(this);
        dot.setBackground(circle(activeProfile != null ? SUCCESS : ERROR));
        statusRow.addView(dot, new LinearLayout.LayoutParams(dp(8), dp(8)));

        statusTitleView = new TextView(this);
        statusTitleView.setTextSize(14f);
        statusTitleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        statusTitleView.setPadding(dp(10), 0, 0, 0);
        statusRow.addView(statusTitleView);
        statusCard.addView(statusRow);

        kernelView = new TextView(this);
        kernelView.setTextColor(MUTED);
        kernelView.setTextSize(11.5f);
        kernelView.setTypeface(Typeface.MONOSPACE);
        kernelView.setPadding(0, dp(8), 0, 0);
        kernelView.setLineSpacing(dp(3), 1f);
        statusCard.addView(kernelView);

        View statusRule = new View(this);
        statusRule.setBackgroundColor(HAIRLINE);
        LinearLayout.LayoutParams statusRuleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        statusRuleLp.topMargin = dp(11);
        statusRuleLp.bottomMargin = dp(10);
        statusCard.addView(statusRule, statusRuleLp);

        LinearLayout rootRow = new LinearLayout(this);
        rootRow.setOrientation(LinearLayout.HORIZONTAL);
        rootRow.setGravity(Gravity.CENTER_VERTICAL);
        rootLabelView = new TextView(this);
        rootLabelView.setTextSize(12f);
        rootLabelView.setTextColor(MUTED);
        rootLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        rootRow.addView(rootLabelView, new LinearLayout.LayoutParams(
                dp(82), ViewGroup.LayoutParams.WRAP_CONTENT));
        rootStatusView = new TextView(this);
        rootStatusView.setTextSize(13f);
        rootStatusView.setTextColor(MUTED);
        rootStatusView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        rootStatusView.setPadding(dp(10), 0, 0, 0);
        rootRow.addView(rootStatusView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusCard.addView(rootRow);

        LinearLayout shizukuRow = new LinearLayout(this);
        shizukuRow.setOrientation(LinearLayout.HORIZONTAL);
        shizukuRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams shizukuRowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        shizukuRowLp.topMargin = dp(6);
        TextView shizukuLabelView = new TextView(this);
        shizukuLabelView.setText("Shizuku");
        shizukuLabelView.setTextSize(12f);
        shizukuLabelView.setTextColor(MUTED);
        shizukuLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        shizukuRow.addView(shizukuLabelView, new LinearLayout.LayoutParams(
                dp(82), ViewGroup.LayoutParams.WRAP_CONTENT));
        shizukuStatusView = new TextView(this);
        shizukuStatusView.setTextSize(13f);
        shizukuStatusView.setTextColor(MUTED);
        shizukuStatusView.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        shizukuStatusView.setPadding(dp(10), 0, 0, 0);
        shizukuRow.addView(shizukuStatusView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        statusCard.addView(shizukuRow, shizukuRowLp);

        // ---------- Exploit selector ----------
        exploitLabelView = new TextView(this);
        exploitLabelView.setTextSize(12.5f);
        exploitLabelView.setTextColor(MUTED);
        exploitLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams exploitLabelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        exploitLabelLp.topMargin = dp(14);
        exploitLabelLp.bottomMargin = dp(6);
        root.addView(exploitLabelView, exploitLabelLp);

        exploitSpinner = new Spinner(this);
        exploitSpinner.setBackground(rounded(SURFACE, 10, HAIRLINE, 1));
        exploitSpinner.setPadding(dp(8), 0, dp(8), 0);
        exploitSpinner.setPopupBackgroundDrawable(rounded(SURFACE_ALT, 10, HAIRLINE, 1));
        exploitAdapter = new ExploitAdapter();
        exploitSpinner.setAdapter(exploitAdapter);
        root.addView(exploitSpinner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));

        // ---------- Manager selector ----------
        managerLabelView = new TextView(this);
        managerLabelView.setTextSize(12.5f);
        managerLabelView.setTextColor(MUTED);
        managerLabelView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        labelLp.topMargin = dp(14);
        labelLp.bottomMargin = dp(6);
        root.addView(managerLabelView, labelLp);

        managerSpinner = new Spinner(this);
        managerSpinner.setBackground(rounded(SURFACE, 10, HAIRLINE, 1));
        managerSpinner.setPadding(dp(8), 0, dp(8), 0);
        managerSpinner.setPopupBackgroundDrawable(rounded(SURFACE_ALT, 10, HAIRLINE, 1));
        managerAdapter = new ManagerAdapter();
        managerSpinner.setAdapter(managerAdapter);
        root.addView(managerSpinner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));

        // ---------- Primary action ----------
        runButton = new Button(this);
        runButton.setTextColor(BTN_TEXT);
        runButton.setTextSize(15.5f);
        runButton.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        runButton.setAllCaps(false);
        runButton.setStateListAnimator(null);
        runButton.setBackground(primaryButtonBg());
        LinearLayout.LayoutParams runLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(50));
        runLp.topMargin = dp(14);
        root.addView(runButton, runLp);

        // ---------- Secondary actions ----------
        LinearLayout secondary = new LinearLayout(this);
        secondary.setOrientation(LinearLayout.HORIZONTAL);
        cleanButton = ghostButton("");
        exportButton = ghostButton("");
        LinearLayout.LayoutParams ghostLp1 = new LinearLayout.LayoutParams(
                0, dp(42), 1f);
        ghostLp1.topMargin = dp(8);
        ghostLp1.rightMargin = dp(4);
        LinearLayout.LayoutParams ghostLp2 = new LinearLayout.LayoutParams(
                0, dp(42), 1f);
        ghostLp2.topMargin = dp(8);
        ghostLp2.leftMargin = dp(4);
        secondary.addView(cleanButton, ghostLp1);
        secondary.addView(exportButton, ghostLp2);
        root.addView(secondary);

        // ---------- Log panel ----------
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(rounded(LOG_BG, 12, HAIRLINE, 1));
        LinearLayout.LayoutParams logCardLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        logCardLp.topMargin = dp(14);
        root.addView(logCard, logCardLp);

        LinearLayout logHeader = new LinearLayout(this);
        logHeader.setOrientation(LinearLayout.HORIZONTAL);
        logHeader.setGravity(Gravity.CENTER_VERTICAL);
        logHeader.setPadding(dp(14), dp(10), dp(10), dp(8));
        logTitleView = new TextView(this);
        logTitleView.setTextSize(12.5f);
        logTitleView.setTextColor(MUTED);
        logTitleView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        logHeader.addView(logTitleView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        copyView = new TextView(this);
        copyView.setTextColor(ACCENT);
        copyView.setTextSize(12.5f);
        copyView.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        copyView.setPadding(dp(12), dp(4), dp(6), dp(4));
        copyView.setOnClickListener(v -> copyUiLog());
        logHeader.addView(copyView);
        logCard.addView(logHeader);

        View logRule = new View(this);
        logRule.setBackgroundColor(HAIRLINE);
        logCard.addView(logRule, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        logList = new ListView(this);
        logList.setBackgroundColor(Color.TRANSPARENT);
        logList.setCacheColorHint(Color.TRANSPARENT);
        logList.setDivider(null);
        logList.setDividerHeight(0);
        logList.setSelector(new ColorDrawable(Color.TRANSPARENT));
        logList.setOverScrollMode(View.OVER_SCROLL_NEVER);
        logList.setSmoothScrollbarEnabled(false);
        logList.setTranscriptMode(ListView.TRANSCRIPT_MODE_NORMAL);
        logList.setPadding(dp(8), dp(6), dp(8), dp(10));
        logList.setClipToPadding(false);
        logAdapter = new LogAdapter();
        logList.setAdapter(logAdapter);
        logCard.addView(logList, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(root);

        WindowInsetsController controller = getWindow().getDecorView().getWindowInsetsController();
        if (controller != null) {
            controller.setSystemBarsAppearance(0,
                    WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                            | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
        }

        Shizuku.addRequestPermissionResultListener(permissionListener);

        runButton.setOnClickListener(v -> requestOneClick());
        cleanButton.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(t("清理", "Clean Up"))
                .setMessage(t("移除 " + WORK + " 內的暫存檔案。\n"
                                + "若仍有暫停的啟動器或漏洞程序，腳本會拒絕清理。切勿強制終止暫停的啟動器。要繼續嗎？",
                        "Remove temporary files in " + WORK + ".\n"
                                + "The script refuses to clean while a parked launcher or "
                                + "exploit process is present. Never kill a parked launcher. Continue?"))
                .setPositiveButton(t("清理", "Clean"), (d, w) -> startClean())
                .setNegativeButton(t("取消", "Cancel"), null)
                .show());
        exportButton.setOnClickListener(v -> exportLogToSdcard());

        SharedPreferences bootPrefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        String savedExploit = bootPrefs.getString(PREF_EXPLOIT, "98260");
        int startExploit = "99491".equals(savedExploit) ? 1 : 0;
        manager98260Pos = bootPrefs.getInt(PREF_MANAGER_98260, 0);
        if (manager98260Pos < 0 || manager98260Pos >= MANAGER_PKGS.length)
            manager98260Pos = 0;
        manager99491Pos = bootPrefs.getInt(PREF_MANAGER_99491, 0);
        if (manager99491Pos < 0 || manager99491Pos >= MANAGER_PKGS_99491.length)
            manager99491Pos = 0;
        exploitSpinner.setSelection(startExploit, false);
        managerSpinner.setSelection(startExploit == 1 ? manager99491Pos : manager98260Pos, false);
        managerSpinner.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(android.widget.AdapterView<?> parent, View view, int position, long id) {
                if (is99491()) {
                    manager99491Pos = position;
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                            .putInt(PREF_MANAGER_99491, position).apply();
                } else {
                    manager98260Pos = position;
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                            .putInt(PREF_MANAGER_98260, position).apply();
                }
            }

            @Override
            public void onNothingSelected(android.widget.AdapterView<?> parent) {
            }
        });
        exploitSpinner.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(android.widget.AdapterView<?> parent, View view, int position, long id) {
                int p = Math.max(0, Math.min(position, EXPLOIT_MODES.length - 1));
                String mode = EXPLOIT_MODES[p];
                SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
                String prev = prefs.getString(PREF_EXPLOIT, "98260");
                if (mode.equals(prev))
                    return;
                prefs.edit().putString(PREF_EXPLOIT, mode).apply();
                if (managerAdapter != null)
                    managerAdapter.notifyDataSetChanged();
                if (managerSpinner != null)
                    managerSpinner.setSelection("99491".equals(mode) ? manager99491Pos : manager98260Pos, false);
                if ("99491".equals(mode))
                    log(t("已切換到 CVE-2026-99491 — 支援 OneSU、KernelSU、KernelSU Next、BakaSU／ReSukiSU",
                            "Switched to CVE-2026-99491 — supports OneSU, KernelSU, KernelSU Next, BakaSU/ReSukiSU"));
                else
                    log(t("已切換到 CVE-2026-98260", "Switched to CVE-2026-98260"));
                applyLanguage();
            }

            @Override
            public void onNothingSelected(android.widget.AdapterView<?> parent) {
            }
        });

        applyLanguage();

        log(APP_NAME + " v" + VERSION + " — " + t("作者 ", "by ") + AUTHOR);
        if (profilesError != null)
            log(t("核心設定檔錯誤：", "Kernel profile error: ") + profilesError);
        log(t("核心設定檔：", "Kernel profile: ")
                + (activeProfile != null
                ? activeProfile.core.release + " (" + activeProfile.core.displayName + ")"
                : t("目前核心不支援", "current kernel not supported")));
        log(t("支援漏洞：CVE-2026-98260、CVE-2026-99491（OneSU／KernelSU／KernelSU Next／BakaSU-ReSukiSU）",
                "Exploits: CVE-2026-98260, CVE-2026-99491 (OneSU / KernelSU / KernelSU Next / BakaSU-ReSukiSU)"));
        log(t("請先啟動 Shizuku，再按「一鍵 Root」",
                "Start Shizuku first, then tap One-Tap Root"));
        JobState active = JobState.current();
        if (active != null)
            log(t("背景任務仍在執行：", "Background job still running: ")
                    + active.describe() + t(" — 控制項已鎖定", " — controls locked"));
        applyJobState();
        autoRequestShizuku();
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        super.onDestroy();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshShizukuStatus();
        checkRootStatus();
    }

    private void toggleLanguage() {
        lang = zh() ? "en" : "zh";
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        prefs.edit().putString(PREF_LANG, lang).apply();
        applyLanguage();
        refreshShizukuStatus();
        checkRootStatus();
    }

    private void applyLanguage() {
        if (subtitleView != null)
            subtitleView.setText("CVE-2026-98260 · CVE-2026-99491  /  v" + VERSION);
        if (bylineView != null)
            bylineView.setText(t("作者：", "by ") + AUTHOR);
        if (langButton != null)
            langButton.setText(zh() ? "EN" : "繁中");
        if (statusTitleView != null) {
            statusTitleView.setText(profilesError != null
                    ? t("核心設定檔錯誤", "Kernel profile error")
                    : activeProfile != null
                    ? t("核心剖面相符", "Kernel profile matched")
                    : t("核心不支援", "Kernel not supported"));
            statusTitleView.setTextColor(activeProfile != null ? SUCCESS : ERROR);
        }
        if (kernelView != null)
            kernelView.setText(runningKernel + "\n"
                    + (profilesError != null
                    ? t("設定檔無效：", "Invalid profiles: ") + profilesError
                    : activeProfile != null
                    ? activeProfile.core.displayName + "\n" + verifiedSummary()
                    : t("本工具只支援 ", "This tool only supports ")
                            + (profiles != null ? profiles.supportedReleasesText() : "?")));
        if (rootLabelView != null)
            rootLabelView.setText(t("Root 狀態", "Root status"));
        if (exploitLabelView != null)
            exploitLabelView.setText(t("漏洞", "Exploit"));
        if (managerLabelView != null)
            managerLabelView.setText(t("SU 管理器", "SU manager"));
        if (exploitAdapter != null)
            exploitAdapter.notifyDataSetChanged();
        if (managerAdapter != null)
            managerAdapter.notifyDataSetChanged();
        if (runButton != null)
            runButton.setText(t("一鍵 Root", "One-Tap Root"));
        if (cleanButton != null)
            cleanButton.setText(t("清理", "Clean Up"));
        if (exportButton != null)
            exportButton.setText(t("匯出日誌", "Export Log"));
        if (logTitleView != null)
            logTitleView.setText(t("執行日誌", "Log"));
        if (copyView != null)
            copyView.setText(t("複製", "Copy"));
    }

    private boolean is99491() {
        return "99491".equals(selectedExploit());
    }

    private String selectedExploit() {
        int pos = exploitSpinner != null ? exploitSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= EXPLOIT_MODES.length)
            pos = 0;
        return EXPLOIT_MODES[pos];
    }

    private int managerCount() {
        return is99491() ? MANAGER_PKGS_99491.length : MANAGER_PKGS.length;
    }

    private String managerLabel(int position) {
        if (is99491()) {
            if (position < 0 || position >= MANAGER_PKGS_99491.length)
                position = 0;
            if (position == 0)
                return t("自動偵測已安裝的 SU 管理器",
                        "Auto-detect installed SU manager");
            String extra = "";
            if (position == 1)
                extra = zh() ? "（OneSU 版）" : " (OneSU build)";
            else if (position == 2 || position == 3)
                extra = zh() ? "（官方版）" : " (official)";
            return MANAGER_NAMES_99491[position] + "  ·  " + MANAGER_PKGS_99491[position] + extra;
        }
        if (position <= 0 || position >= MANAGER_PKGS.length)
            return t("自動偵測已安裝的 SU 管理器", "Auto-detect installed SU manager");
        return MANAGER_NAMES[position] + "  ·  " + MANAGER_PKGS[position];
    }

    private String exploitLabel(int position) {
        String base = position == 1
                ? "CVE-2026-99491 · Wacom HID UAF"
                : "CVE-2026-98260 · POSIX CPU timer UAF";
        if (activeProfile != null)
            base += "  ·  " + exploitStatusText(position == 1 ? "99491" : "98260");
        return base;
    }

    private String exploitStatusText(String exploit) {
        KernelProfiles.ExploitProfile ep = activeProfile.exploit(exploit);
        if (ep == null)
            return t("未提供", "not available");
        return ep.verified ? t("已驗證", "verified") : t("未驗證", "unverified");
    }

    private String verifiedSummary() {
        return "CVE-2026-98260: " + exploitStatusText("98260")
                + " · CVE-2026-99491: " + exploitStatusText("99491");
    }

    private String profileInfoText() {
        if (profilesError != null)
            return t("設定檔錯誤：", "Profile error: ") + profilesError;
        if (activeProfile != null)
            return activeProfile.core.release + "\n"
                    + activeProfile.core.displayName + "\n" + verifiedSummary();
        if (profiles != null)
            return t("目前核心不支援。支援：", "Unsupported kernel. Supported: ")
                    + profiles.supportedReleasesText();
        return "?";
    }

    private void showAbout() {
        new AlertDialog.Builder(this)
                .setTitle(t("關於 ", "About ") + APP_NAME)
                .setMessage(APP_NAME + " v" + VERSION + "\n"
                        + t("作者：", "Author: ") + AUTHOR + "\n"
                        + t("倉庫：", "Repository: ") + REPO + "\n\n"
                        + t("核心設定檔：\n", "Kernel profile:\n")
                        + profileInfoText() + "\n\n"
                        + "CVE-2026-98260 — Linux kernel POSIX CPU timer use-after-free.\n"
                        + "CVE-2026-99491 — Wacom HID use-after-free.\n\n"
                        + t("98260 管理器：KernelSU v3.3.1／v3.3.2、KernelSU Next v3.4.2、"
                                + "BakaSU／ReSukiSU v4.2.0-rc3。\n"
                                + "99491 管理器：OneSU v3.3.1、KernelSU v3.3.1／v3.3.2、KernelSU Next v3.4.2、"
                                + "BakaSU／ReSukiSU v4.2.0-rc3。\n\n"
                                + "僅供在自己的裝置上測試與研究。",
                        "98260 managers: KernelSU v3.3.1/v3.3.2, KernelSU Next v3.4.2, "
                                + "BakaSU/ReSukiSU v4.2.0-rc3.\n"
                                + "99491 managers: OneSU v3.3.1, KernelSU v3.3.1/v3.3.2, KernelSU Next v3.4.2, "
                                + "BakaSU/ReSukiSU v4.2.0-rc3.\n\n"
                                + "For testing and research on devices you own."))
                .setPositiveButton(t("關閉", "Close"), null)
                .show();
    }

    // ---------- Style helpers ----------

    private GradientDrawable rounded(int fill, float radiusDp, int strokeColor, float strokeDp) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.RECTANGLE);
        g.setColor(fill);
        g.setCornerRadius(dp((int) radiusDp));
        if (strokeDp > 0)
            g.setStroke(dp((int) strokeDp), strokeColor);
        return g;
    }

    private GradientDrawable circle(int fill) {
        GradientDrawable g = new GradientDrawable();
        g.setShape(GradientDrawable.OVAL);
        g.setColor(fill);
        return g;
    }

    private StateListDrawable primaryButtonBg() {
        StateListDrawable sl = new StateListDrawable();
        GradientDrawable disabled = rounded(SURFACE_ALT, 10, HAIRLINE, 1);
        GradientDrawable pressed = rounded(0xFFC5D0DE, 10, 0, 0);
        GradientDrawable normal = rounded(0xFFE8EDF3, 10, 0, 0);
        sl.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        sl.addState(new int[]{android.R.attr.state_pressed}, pressed);
        sl.addState(new int[]{}, normal);
        return sl;
    }

    private StateListDrawable ghostButtonBg() {
        StateListDrawable sl = new StateListDrawable();
        GradientDrawable disabled = rounded(SURFACE, 10, HAIRLINE, 1);
        GradientDrawable pressed = rounded(SURFACE_ALT, 10, HAIRLINE, 1);
        GradientDrawable normal = rounded(SURFACE, 10, HAIRLINE, 1);
        sl.addState(new int[]{-android.R.attr.state_enabled}, disabled);
        sl.addState(new int[]{android.R.attr.state_pressed}, pressed);
        sl.addState(new int[]{}, normal);
        return sl;
    }

    private Button ghostButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(INK);
        b.setTextSize(13f);
        b.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        b.setAllCaps(false);
        b.setStateListAnimator(null);
        b.setBackground(ghostButtonBg());
        return b;
    }

    private final class ManagerAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return managerCount();
        }

        @Override
        public Object getItem(int position) {
            return managerLabel(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        private TextView makeView(int position, boolean dropdown) {
            TextView tv = new TextView(MainActivity.this);
            tv.setText(managerLabel(position));
            tv.setTextColor(INK);
            tv.setTextSize(13.5f);
            tv.setSingleLine(true);
            tv.setGravity(Gravity.CENTER_VERTICAL);
            tv.setPadding(dp(12), dp(12), dp(12), dp(12));
            if (dropdown)
                tv.setBackgroundColor(SURFACE_ALT);
            return tv;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            return makeView(position, false);
        }

        @Override
        public View getDropDownView(int position, View convertView, ViewGroup parent) {
            return makeView(position, true);
        }
    }

    private final class ExploitAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return EXPLOIT_MODES.length;
        }

        @Override
        public Object getItem(int position) {
            return exploitLabel(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        private TextView makeView(int position, boolean dropdown) {
            TextView tv = new TextView(MainActivity.this);
            tv.setText(exploitLabel(position));
            tv.setTextColor(INK);
            tv.setTextSize(13.5f);
            tv.setSingleLine(true);
            tv.setGravity(Gravity.CENTER_VERTICAL);
            tv.setPadding(dp(12), dp(12), dp(12), dp(12));
            if (dropdown)
                tv.setBackgroundColor(SURFACE_ALT);
            return tv;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            return makeView(position, false);
        }

        @Override
        public View getDropDownView(int position, View convertView, ViewGroup parent) {
            return makeView(position, true);
        }
    }

    // ---------- State / workflow ----------

    private void applyJobState() {
        setControlsEnabled(JobState.current() == null);
    }

    private void setControlsEnabled(boolean enabled) {
        if (runButton != null) {
            runButton.setEnabled(enabled);
            runButton.setAlpha(enabled ? 1f : 0.55f);
        }
        if (cleanButton != null) {
            cleanButton.setEnabled(enabled);
            cleanButton.setAlpha(enabled ? 1f : 0.45f);
        }
        if (exportButton != null) {
            // Export stays usable while a job is running so a stuck run can
            // still provide its log.
            exportButton.setEnabled(true);
            exportButton.setAlpha(1f);
        }
        if (exploitSpinner != null) {
            exploitSpinner.setEnabled(enabled);
            exploitSpinner.setAlpha(enabled ? 1f : 0.5f);
        }
        if (managerSpinner != null) {
            managerSpinner.setEnabled(enabled);
            managerSpinner.setAlpha(enabled ? 1f : 0.5f);
        }
        if (langButton != null)
            langButton.setAlpha(1f);
    }

    private void autoRequestShizuku() {
        try {
            if (!Shizuku.pingBinder()) {
                log(t("Shizuku 尚未執行 — 請先啟動 Shizuku",
                        "Shizuku is not running — start Shizuku first"));
                refreshShizukuStatus();
                checkRootStatus();
            } else if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                log(t("Shizuku 權限已授予", "Shizuku permission granted"));
                refreshShizukuStatus();
                checkRootStatus();
            } else {
                log(t("正在請求 Shizuku 權限 — 授權後會自動繼續",
                        "Requesting Shizuku permission — continuing automatically after grant"));
                refreshShizukuStatus();
                checkRootStatus();
                Shizuku.requestPermission(REQ_SHIZUKU);
            }
        } catch (Throwable e) {
            log(t("Shizuku 狀態檢查失敗：", "Shizuku status check failed: ") + e);
            postShizukuStatus(t("無法偵測", "Unavailable"), ERROR);
            checkRootStatus();
        }
    }

    private void refreshShizukuStatus() {
        if (shizukuStatusView == null)
            return;
        boolean ready;
        boolean granted;
        try {
            ready = Shizuku.pingBinder();
            granted = ready
                    && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable e) {
            postShizukuStatus(t("無法偵測", "Unavailable"), ERROR);
            return;
        }
        if (!ready)
            postShizukuStatus(t("未執行", "Not running"), ERROR);
        else if (!granted)
            postShizukuStatus(t("執行中 · 未授權", "Running · not granted"), WARN);
        else
            postShizukuStatus(t("執行中 · 已授權", "Running · granted"), SUCCESS);
    }

    private void postShizukuStatus(final String text, final int color) {
        runOnUiThread(() -> {
            if (isDestroyed() || shizukuStatusView == null)
                return;
            shizukuStatusView.setText(text);
            shizukuStatusView.setTextColor(color);
        });
    }

    private void checkRootStatus() {
        if (rootStatusView == null)
            return;
        refreshShizukuStatus();
        if (!rootCheckInFlight.compareAndSet(false, true))
            return;
        postRootStatus(t("偵測中…", "Checking…"), MUTED, "");
        new Thread(() -> {
            boolean rooted = false;
            String detail = "";
            try {
                boolean shizukuShell;
                try {
                    shizukuShell = Shizuku.pingBinder()
                            && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED;
                } catch (Throwable e) {
                    shizukuShell = false;
                }
                String out = shizukuShell
                        ? shellCommand(
                                "if command -v su >/dev/null 2>&1; then "
                                        + "if command -v timeout >/dev/null 2>&1; then "
                                        + "timeout 3 su -c id </dev/null 2>&1; "
                                        + "else su -c id </dev/null 2>&1; fi; fi",
                                true, true)
                        : localRootProbe();
                if (out != null && (out.contains("uid=0(") || out.contains("uid=0 "))) {
                    rooted = true;
                    String ctx = contextOf(out);
                    detail = ctx.isEmpty() ? "uid=0" : "uid=0 · " + ctx;
                }
            } catch (Throwable e) {
                rooted = false;
            }
            final boolean isRooted = rooted;
            final String rootDetail = detail;
            runOnUiThread(() -> {
                rootCheckInFlight.set(false);
                if (isDestroyed() || rootStatusView == null)
                    return;
                if (isRooted)
                    postRootStatus(t("已 Root", "Rooted"), SUCCESS, rootDetail);
                else
                    postRootStatus(t("未 Root", "Not rooted"), ERROR, "");
            });
        }, "rootmygalaxy-root-check").start();
    }

    private static String localRootProbe() {
        try {
            Process p = new ProcessBuilder("/system/bin/su", "-c", "id")
                    .redirectErrorStream(true).start();
            try {
                if (!p.waitFor(3, TimeUnit.SECONDS)) {
                    p.destroy();
                    return "";
                }
            } catch (InterruptedException e) {
                p.destroy();
                Thread.currentThread().interrupt();
                return "";
            }
            StringBuilder sb = new StringBuilder();
            try (InputStream in = p.getInputStream()) {
                byte[] buf = new byte[512];
                int n;
                while ((n = in.read(buf)) > 0)
                    sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
            return sb.toString();
        } catch (Throwable e) {
            return "";
        }
    }

    private void postRootStatus(final String text, final int color, final String detail) {
        runOnUiThread(() -> {
            if (isDestroyed() || rootStatusView == null)
                return;
            rootStatusView.setText(text + (detail.isEmpty() ? "" : "  ·  " + detail));
            rootStatusView.setTextColor(color);
        });
    }

    private static String contextOf(String out) {
        int i = out.indexOf("context=");
        if (i < 0)
            return "";
        String s = out.substring(i + 8).trim();
        int end = s.indexOf('\n');
        if (end >= 0)
            s = s.substring(0, end);
        int sp = s.indexOf(' ');
        if (sp >= 0)
            s = s.substring(0, sp);
        return s.trim();
    }

    private void requestOneClick() {
        if (JobState.current() != null) {
            log(t("已有任務正在執行，請稍候", "A job is already running, please wait"));
            return;
        }
        if (activeProfile == null) {
            if (profilesError != null) {
                log(t("核心設定檔錯誤：", "Kernel profile error: ") + profilesError);
                log(t("已中止：設定檔無效", "Aborted: invalid profile data"));
            } else {
                String running = System.getProperty("os.version", "?");
                log(t("核心版本不符：目前=", "Kernel mismatch: current=") + running);
                log(t("本工具只支援 ", "This tool only supports ")
                        + (profiles != null ? profiles.supportedReleasesText() : "?")
                        + t(" — 已中止", " — aborted"));
            }
            return;
        }
        final String mode = selectedExploit();
        KernelProfiles.ExploitProfile ep = activeProfile.exploit(mode);
        if (ep == null) {
            log(t("目前核心沒有 CVE-2026-", "No CVE-2026-") + mode
                    + t(" 的設定檔 — 已中止", " profile for this kernel — aborted"));
            return;
        }
        if (!ep.verified) {
            log(t("此設定檔尚未實機驗證：CVE-2026-",
                    "This profile is not device-tested: CVE-2026-") + mode);
            new AlertDialog.Builder(this)
                    .setTitle(t("未驗證的設定檔", "Unverified profile"))
                    .setMessage(t("CVE-2026-" + mode + " 的設定檔尚未在實機驗證，"
                                    + "可能失敗或造成核心 panic。仍要繼續嗎？",
                            "The CVE-2026-" + mode + " profile has not been verified on "
                                    + "a device. It may fail or panic the kernel. Continue?"))
                    .setPositiveButton(t("繼續", "Continue"),
                            (d, w) -> requestOneClickAfterProfileCheck())
                    .setNegativeButton(t("取消", "Cancel"),
                            (d, w) -> log(t("已取消未驗證設定檔",
                                    "Cancelled unverified profile")))
                    .show();
            return;
        }
        requestOneClickAfterProfileCheck();
    }

    private void requestOneClickAfterProfileCheck() {
        if (is99491()) {
            String mgr = resolve99491Manager();
            if (mgr == null) {
                log(t("CVE-2026-99491 需要下列其中一種管理器：OneSU v3.3.1、KernelSU v3.3.1／v3.3.2、KernelSU-Next v3.4.2、BakaSU／ReSukiSU v4.2.0-rc3",
                        "CVE-2026-99491 needs one of: OneSU v3.3.1, KernelSU v3.3.1/v3.3.2, KernelSU-Next v3.4.2, BakaSU/ReSukiSU v4.2.0-rc3"));
                String v = managerVersion("me.weishu.kernelsu");
                if (v != null)
                    log(t("目前 me.weishu.kernelsu 版本：", "Installed me.weishu.kernelsu version: ") + v);
                log(t("請安裝/選擇對應版本的管理器 — 已中止",
                        "Install/select a matching manager version — aborted"));
                return;
            }
        }
        try {
            if (!Shizuku.pingBinder()) {
                log(t("Shizuku 尚未執行 — 請啟動 Shizuku 並允許 ADB 存取",
                        "Shizuku is not running — start Shizuku and allow ADB access"));
                return;
            }
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startOneClickThread();
            } else {
                pendingOneClick = true;
                log(t("正在請求 Shizuku 權限 — 授權後會自動繼續",
                        "Requesting Shizuku permission — continuing automatically after grant"));
                Shizuku.requestPermission(REQ_SHIZUKU);
            }
        } catch (Throwable e) {
            log(t("Shizuku 檢查失敗：", "Shizuku check failed: ") + e);
        }
    }

    private String selectedManagerPkg() {
        int pos = managerSpinner != null ? managerSpinner.getSelectedItemPosition() : 0;
        if (is99491()) {
            if (pos < 0 || pos >= MANAGER_PKGS_99491.length)
                pos = 0;
            return MANAGER_PKGS_99491[pos];
        }
        if (pos < 0 || pos >= MANAGER_PKGS.length)
            return "auto";
        return MANAGER_PKGS[pos];
    }

    private String selectedFlavor99491() {
        int pos = managerSpinner != null ? managerSpinner.getSelectedItemPosition() : 0;
        if (pos < 0 || pos >= FLAVORS_99491.length)
            pos = 0;
        return FLAVORS_99491[pos];
    }

    /** Flavor with a published Root My Galaxy paired ksud, or "" if unknown. */
    private String selectedFlavor() {
        if (is99491())
            return "";
        String requested = selectedManagerPkg();
        String pkg = resolveManagerPkg(requested);
        if (pkg == null || pkg.isEmpty())
            pkg = requested;
        if (pkg == null)
            return "";
        switch (pkg) {
            case "me.weishu.kernelsu":
            case "me.weishu.kernelsu.pr":
                return "ksu";
            case "com.rifsxd.ksunext":
            case "com.rifsxd.ksunext.pr":
                return "ksun";
            case "com.resukisu.resukisu":
            case "com.resukisu.resukisu.pr":
            case "org.bakasu.bakasu":
                return "rsksu";
            default:
                return "";
        }
    }

    private void startOneClickThread() {
        final JobState js = JobState.tryStart(JobState.Kind.RUN);
        if (js == null) {
            log(t("已有任務正在執行，請稍後再試", "A job is already running, try again later"));
            return;
        }
        final String mode = selectedExploit();
        String resolved = "99491".equals(mode) ? resolve99491Manager() : selectedManagerPkg();
        final String mgrPkg = resolved != null ? resolved : selectedManagerPkg();
        startJobKeepAlive();
        setControlsEnabled(false);
        new Thread(() -> {
            boolean done = false, failed = false, parked = false;
            String usedManager = null;
            try {
                log(t("=== 一鍵 Root 開始 === 漏洞=", "=== One-Tap Root started === exploit=")
                        + mode + t(" 管理器=", " manager=") + mgrPkg);
                deployAll();
                String so = magicSoPath();
                String soCheck = shell("test -r " + shellQuote(so)
                        + " && echo OK || echo MISSING");
                if (!soCheck.contains("OK")) {
                    String fb = WORK + "/libmagicroot.so";
                    if (shell("test -r " + shellQuote(fb)
                            + " && echo OK || echo MISSING").contains("OK"))
                        so = fb;
                    else
                        throw new IllegalStateException("Missing native library " + so);
                }
                StringBuilder env = new StringBuilder();
                env.append("CVE_MANAGER_PKG=").append(shellQuote(mgrPkg))
                        .append(" CVE_EXPLOIT_MODE=").append(shellQuote(mode));
                if (activeProfile != null && profiles != null) {
                    env.append(" CVE_PROFILE_ENV=")
                            .append(shellQuote(WORK + "/" + profiles.envAssetPath(activeProfile)));
                }
                if ("99491".equals(mode)) {
                    env.append(" CVE_KSU_MANAGER=").append(shellQuote(mgrPkg));
                    env.append(" CVE99491_MANAGER=").append(shellQuote(mgrPkg));
                    env.append(" CVE99491_FLAVOR=").append(shellQuote(selectedFlavor99491()));
                    Integer appid = managerAppId(mgrPkg);
                    if (appid != null)
                        env.append(" CVE_KSU_MANAGER_APPID=").append(appid);
                    String lib = managerKsudLib(mgrPkg);
                    if (lib != null && !lib.isEmpty())
                        env.append(" CVE_KSU_MANAGER_LIB=").append(shellQuote(lib));
                }
                String cmd = "cd " + shellQuote(WORK) + " || exit 9; "
                        + env + " sh run.sh " + shellQuote(so) + " 2>&1";
                Process p = shellProcess(cmd);
                try (BufferedReader r = new BufferedReader(
                        new InputStreamReader(p.getInputStream(), "UTF-8"))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        if (line.equals("DONE")) done = true;
                        if (line.equals("PARKED=1")) parked = true;
                        if (line.startsWith("FAIL=")) failed = true;
                        if (line.startsWith("manager="))
                            usedManager = line.substring("manager=".length()).trim();
                        appendRunLine(line);
                    }
                }
                int rc = p.waitFor();
                if (done && rc == 0 && !failed) {
                    log(parked
                            ? t("Root 完成，但啟動器保留了 zombie（PARKED=1）。請勿清理或再次執行。",
                                    "Root done, but a launcher kept a zombie (PARKED=1). Do not clean or run again.")
                            : t("Root 完成 — 已載入 SU 管理器", "Root complete — SU manager loaded"));
                    try {
                        String id = shell("su -c id 2>&1").trim();
                        if (!id.isEmpty()) log("su -c id: " + id);
                    } catch (Throwable ignored) {
                    }
                    String target = (usedManager != null && !usedManager.isEmpty())
                            ? usedManager : mgrPkg;
                    launchManager(target);
                } else if (parked) {
                    log(t("Root 失敗，且啟動器保留了 zombie（PARKED=1）。請勿清理或再次執行。",
                            "Root failed and a launcher kept a zombie (PARKED=1). Do not clean or run again."));
                } else {
                    log(t("Root 失敗", "Root failed")
                            + (failed ? t("（run.sh 回報 FAIL）", " (run.sh reported FAIL)")
                            : " rc=" + rc));
                }
            } catch (Throwable e) {
                log(t("執行失敗：", "Run failed: ") + e);
            } finally {
                exportLogToSdcard();
                endJob(js);
                checkRootStatus();
            }
        }, "rootmygalaxy-oneclick").start();
    }

    private boolean managerInstalled(String pkg) {
        try {
            return getPackageManager().getLaunchIntentForPackage(pkg) != null;
        } catch (Throwable e) {
            return false;
        }
    }

    private String managerVersion(String pkg) {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(pkg, 0);
            return (pi.versionName == null ? "?" : pi.versionName)
                    + " (" + pi.getLongVersionCode() + ")";
        } catch (Throwable e) {
            return null;
        }
    }

    private boolean isOneSuPkg(String pkg) {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(pkg, 0);
            String vn = pi.versionName == null ? "" : pi.versionName;
            String lower = vn.toLowerCase(Locale.US);
            return vn.startsWith("samsung-v3.3.1") || lower.contains("onesu")
                    || pi.getLongVersionCode() == 32795L;
        } catch (Throwable e) {
            return false;
        }
    }

    private boolean isFlavorPkg(String pkg, String flavor) {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(pkg, 0);
            String vn = pi.versionName == null ? "" : pi.versionName;
            String lower = vn.toLowerCase(Locale.US);
            String mv = vn.replaceFirst("^[vV]", "");
            boolean onesu = vn.startsWith("samsung-v3.3.1") || lower.contains("onesu")
                    || pi.getLongVersionCode() == 32795L;
            switch (flavor) {
                case "onesu":
                    return onesu;
                case "ksu":
                    return !onesu && mv.equals("3.3.1");
                case "ksu332":
                    return !onesu && mv.equals("3.3.2");
                case "ksun":
                    return mv.equals("3.4.2");
                case "rsksu":
                    return mv.equals("4.2.0-rc3");
                default:
                    return false;
            }
        } catch (Throwable e) {
            return false;
        }
    }

    private String installedPkgForFlavor(String flavor) {
        String[] pkgs;
        switch (flavor) {
            case "onesu":
            case "ksu":
            case "ksu332":
                pkgs = new String[]{"me.weishu.kernelsu", "me.weishu.kernelsu.pr"};
                break;
            case "ksun":
                pkgs = new String[]{"com.rifsxd.ksunext", "com.rifsxd.ksunext.pr"};
                break;
            case "rsksu":
                pkgs = new String[]{"com.resukisu.resukisu", "com.resukisu.resukisu.pr",
                        "org.bakasu.bakasu"};
                break;
            default:
                return null;
        }
        for (String pkg : pkgs) {
            if (managerInstalled(pkg) && isFlavorPkg(pkg, flavor))
                return pkg;
        }
        return null;
    }

    /** Installed manager package for the selected 99491 row/auto, or null. */
    private String resolve99491Manager() {
        String flavor = selectedFlavor99491();
        if (!"auto".equals(flavor))
            return installedPkgForFlavor(flavor);
        for (String f : new String[]{"onesu", "ksu332", "ksu", "ksun", "rsksu"}) {
            String pkg = installedPkgForFlavor(f);
            if (pkg != null)
                return pkg;
        }
        return null;
    }

    private String managerKsudLib(String pkg) {
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(pkg, 0);
            if (ai.nativeLibraryDir != null) {
                File f = new File(ai.nativeLibraryDir, "libksud.so");
                if (f.isFile())
                    return f.getAbsolutePath();
            }
            if (ai.sourceDir != null) {
                File base = new File(ai.sourceDir).getParentFile();
                if (base != null) {
                    for (String abi : new String[]{"arm64", "arm64-v8a"}) {
                        File f = new File(new File(base, "lib/" + abi), "libksud.so");
                        if (f.isFile())
                            return f.getAbsolutePath();
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private Integer managerAppId(String pkg) {
        try {
            return getPackageManager().getApplicationInfo(pkg, 0).uid % 100000;
        } catch (Throwable e) {
            return null;
        }
    }

    private String resolveManagerPkg(String requested) {
        if (requested != null && !requested.isEmpty() && !"auto".equals(requested)) {
            if (managerInstalled(requested))
                return requested;
            // The selected package may be a .pr build or use an old/alias name.
            for (String[] variants : MANAGER_VARIANTS) {
                if (!variants[0].equals(requested))
                    continue;
                for (String p : variants) {
                    if (managerInstalled(p))
                        return p;
                }
                break;
            }
            return requested;
        }
        for (String p : MANAGER_ALIASES) {
            if (managerInstalled(p))
                return p;
        }
        return null;
    }

    private void launchManager(String requestedPkg) {
        final String pkg = resolveManagerPkg(requestedPkg);
        if (pkg == null || pkg.isEmpty()) {
            log(t("找不到可開啟的 SU 管理器", "No SU manager to open"));
            return;
        }
        new Handler(Looper.getMainLooper()).postDelayed(() -> {
            Throwable lastErr = null;
            try {
                Intent intent = getPackageManager().getLaunchIntentForPackage(pkg);
                if (intent != null) {
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                            | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
                    startActivity(intent);
                    log(t("已自動開啟 SU 管理器：", "Opened SU manager: ") + pkg);
                    return;
                }
            } catch (Throwable e) {
                lastErr = e;
            }
            // Package visibility or intent resolution can still fail; start it
            // through the Shizuku shell (uid 2000), the same way adb shell does.
            final Throwable firstErr = lastErr;
            new Thread(() -> launchManagerViaShell(pkg, firstErr),
                    "rootmygalaxy-launch").start();
        }, 900);
    }

    private void launchManagerViaShell(String pkg, Throwable firstErr) {
        String detail = "";
        try {
            String out = shell("monkey -p " + shellQuote(pkg)
                    + " -c android.intent.category.LAUNCHER 1 2>&1");
            if (out.contains("Events injected")) {
                log(t("已自動開啟 SU 管理器：", "Opened SU manager: ") + pkg);
                return;
            }
            detail = out.trim();
        } catch (Throwable e) {
            detail = String.valueOf(e);
        }
        try {
            String comp = shell("cmd package resolve-activity --brief "
                    + shellQuote(pkg) + " 2>/dev/null | tail -n 1").trim();
            if (comp.contains("/")) {
                String out = shell("am start -a android.intent.action.MAIN"
                        + " -c android.intent.category.LAUNCHER -n "
                        + shellQuote(comp) + " 2>&1");
                if (!out.contains("Error") && !out.contains("Exception")
                        && !out.contains("Permission Denial")) {
                    log(t("已自動開啟 SU 管理器：", "Opened SU manager: ") + pkg);
                    return;
                }
                detail = out.trim();
            }
        } catch (Throwable e) {
            detail = String.valueOf(e);
        }
        log(t("無法自動開啟 SU 管理器：", "Could not open SU manager: ") + pkg
                + (detail.isEmpty() ? "" : " — " + detail)
                + (firstErr != null ? " (" + firstErr + ")" : ""));
    }

    private void deployAll() throws Exception {
        log(t("正在部署資產到 ", "Deploying assets to ") + WORK + " ...");
        String[] names = deployNames();
        java.util.TreeSet<String> dirs = new java.util.TreeSet<>();
        dirs.add(WORK);
        for (String name : names) {
            int slash = name.lastIndexOf('/');
            if (slash > 0)
                dirs.add(WORK + "/" + name.substring(0, slash));
        }
        StringBuilder preCmd = new StringBuilder();
        for (String dir : dirs)
            preCmd.append("mkdir -p ").append(shellQuote(dir)).append(" && ");
        preCmd.append("echo OK || echo FAIL");
        String pre = shell(preCmd.toString());
        if (!pre.contains("OK"))
            throw new IllegalStateException("Cannot create work directories under " + WORK);
        for (String name : names) {
            profiles.verifyAssetHash(name);
            stageAsset(name);
        }
        stageNativeSo();
        log(t("資產部署完成", "Deployment complete"));
    }

    private void startClean() {
        final JobState js = JobState.tryStart(JobState.Kind.CLEAN);
        if (js == null) {
            log(t("已有任務正在執行，請稍後再試", "A job is already running, try again later"));
            return;
        }
        startJobKeepAlive();
        setControlsEnabled(false);
        new Thread(() -> {
            try {
                log(t("正在清理...", "Cleaning up..."));
                String d = shellQuote(WORK);
                String fallback = "rm -rf " + d + "; echo CLEAN_OK";
                String cmd = "if [ -f " + shellQuote(WORK + "/clean.sh")
                        + " ]; then sh " + shellQuote(WORK + "/clean.sh")
                        + "; else " + fallback + "; fi";
                log(shell(cmd));
            } catch (Throwable e) {
                log(t("清理失敗：", "Clean failed: ") + e);
            } finally {
                endJob(js);
                checkRootStatus();
            }
        }, "rootmygalaxy-clean").start();
    }

    private void startJobKeepAlive() {
        try {
            JobService.start(this);
        } catch (Throwable e) {
            log(t("前景保活失敗：", "Foreground keep-alive failed: ") + e);
        }
    }

    private void endJob(JobState js) {
        try {
            JobService.stop(this);
        } catch (Throwable ignored) {
        }
        if (js != null)
            js.finish();
        runOnUiThread(() -> {
            if (!isDestroyed())
                applyJobState();
        });
    }

    private String[] deployNames() throws Exception {
        if (profiles == null || activeProfile == null)
            throw new IllegalStateException(profilesError != null
                    ? profilesError : "No matching kernel profile");
        String mode = selectedExploit();
        if (activeProfile.exploit(mode) == null)
            throw new IllegalStateException("profile " + activeProfile.id
                    + " has no exploit " + mode);
        ArrayList<String> names = new ArrayList<>();
        for (String n : BASE_ASSETS)
            names.add(n);
        if ("99491".equals(mode)) {
            names.add("run_99491.sh");
            names.add("s26u_99491");
        }
        names.add(profiles.envAssetPath(activeProfile));
        names.addAll(profiles.profileAssetPaths(activeProfile, mode));
        java.util.Collections.sort(names);
        return names.toArray(new String[0]);
    }

    private void stageAsset(String name) throws Exception {
        boolean script = name.endsWith(".sh");
        boolean text = script || name.endsWith(".txt") || name.endsWith(".md")
                || name.endsWith(".env") || name.endsWith(".json");
        if (!text) {
            try (InputStream in = getAssets().open(name)) {
                stageStream(in, WORK + "/" + name, name, "644", -1);
            }
            return;
        }
        // Always write LF line endings to the device.  A CRLF run.sh makes
        // Android's /system/bin/sh fail on the shebang/options (run.sh[10]:
        // set: - : unknown option).
        byte[] raw;
        try (InputStream in = getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0)
                bos.write(buf, 0, n);
            raw = bos.toByteArray();
        }
        byte[] norm = normalizeLf(raw);
        try (InputStream in = new ByteArrayInputStream(norm)) {
            stageStream(in, WORK + "/" + name, name,
                    script ? "755" : "644", norm.length);
        }
    }

    /** Strip CR from CRLF line endings so scripts run on Android sh. */
    private static byte[] normalizeLf(byte[] in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
        for (int i = 0; i < in.length; i++) {
            byte b = in[i];
            if (b == '\r' && i + 1 < in.length && in[i + 1] == '\n')
                continue;
            out.write(b);
        }
        return out.toByteArray();
    }

    private long stageStream(InputStream in, String dst, String label, String mode,
                             long expectedBytes) throws Exception {
        String tmp = dst + ".tmp." + Long.toHexString(System.nanoTime());
        long total = 0;
        Process p = shellProcess("cat > " + shellQuote(tmp));
        try {
            try (OutputStream out = p.getOutputStream()) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    total += n;
                }
                out.flush();
            }
            int rc = p.waitFor();
            if (rc != 0)
                throw new IllegalStateException(label + " cat rc=" + rc);
        } catch (Throwable e) {
            try {
                p.destroy();
            } catch (Throwable ignored) {
            }
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            throw e;
        }
        if (expectedBytes >= 0 && total != expectedBytes) {
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            throw new IllegalStateException(label + " read incomplete read=" + total
                    + " expected=" + expectedBytes);
        }
        String verify = shell("chmod " + mode + " " + shellQuote(tmp)
                + " 2>&1; rc=$?; sz=$(stat -c %s " + shellQuote(tmp)
                + " 2>&1); echo CHMOD_RC=$rc; echo SIZE=$sz");
        int chmodRc = -1;
        long written = -1;
        for (String line : verify.split("\n")) {
            line = line.trim();
            if (line.startsWith("CHMOD_RC=")) {
                try {
                    chmodRc = Integer.parseInt(line.substring(9).trim());
                } catch (Throwable ignored) {
                }
            } else if (line.startsWith("SIZE=")) {
                try {
                    written = Long.parseLong(line.substring(5).trim());
                } catch (Throwable ignored) {
                }
            }
        }
        if (chmodRc != 0 || written != total) {
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            if (chmodRc != 0)
                throw new IllegalStateException(label + " chmod rc=" + chmodRc);
            throw new IllegalStateException(label + " write incomplete read=" + total
                    + " written=" + written);
        }
        String mv = shell("mv -f " + shellQuote(tmp) + " " + shellQuote(dst)
                + " 2>&1; echo MV_RC=$?");
        if (!mv.contains("MV_RC=0")) {
            try {
                shell("rm -f " + shellQuote(tmp));
            } catch (Throwable ignored) {
            }
            throw new IllegalStateException(label + " rename failed");
        }
        return total;
    }

    private String magicSoPath() {
        try {
            String dir = getApplicationInfo().nativeLibraryDir;
            if (dir != null && !dir.isEmpty()) {
                File f = new File(dir, "libmagicroot.so");
                if (f.isFile())
                    return f.getAbsolutePath();
            }
        } catch (Throwable e) {
            log("nativeLibraryDir: " + e);
        }
        return WORK + "/libmagicroot.so";
    }

    private static String shellQuote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private void stageNativeSo() throws Exception {
        String dir = getApplicationInfo().nativeLibraryDir;
        if (dir == null || dir.isEmpty())
            throw new IllegalStateException("nativeLibraryDir unavailable; cannot deploy libmagicroot.so");
        File src = new File(dir, "libmagicroot.so");
        if (!src.isFile())
            throw new IllegalStateException("Missing " + src + " — reinstall the APK and retry");
        try (InputStream in = new FileInputStream(src)) {
            stageStream(in, WORK + "/libmagicroot.so", "libmagicroot.so",
                    "755", src.length());
        }
    }

    private String shell(String cmd) throws Exception {
        return shellCommand(cmd, true, false);
    }

    private String shellCommand(String cmd, boolean allowPermissionRequest,
                                boolean quiet) throws Exception {
        Process p = shellProcess(cmd, allowPermissionRequest, quiet);
        StringBuilder sb = new StringBuilder();
        try (BufferedReader r = new BufferedReader(
                new InputStreamReader(p.getInputStream(), "UTF-8"))) {
            String line;
            while ((line = r.readLine()) != null)
                sb.append(line).append('\n');
        }
        p.waitFor();
        return sb.toString();
    }

    private Process shellProcess(String cmd) throws Exception {
        return shellProcess(cmd, true, false);
    }

    private Process shellProcess(String cmd, boolean allowPermissionRequest,
                                 boolean quiet) throws Exception {
        IBinder binder = Shizuku.getBinder();
        if (binder == null || !binder.pingBinder())
            throw new IllegalStateException("Shizuku unavailable");
        IShizukuService service = IShizukuService.Stub.asInterface(new ShizukuBinderWrapper(binder));
        IRemoteProcess remote = service.newProcess(
                new String[]{"sh", "-c", cmd},
                new String[]{"PATH=/system/bin:/system/xbin:/data/adb/ksu/bin",
                        "HOME=/data/local/tmp", "TMPDIR=/data/local/tmp"},
                "/data/local/tmp");
        if (remote == null)
            throw new IllegalStateException("Shizuku refused to start a shell");
        return new RemoteProcess(remote);
    }

    // ---------- Logging ----------

    private static String tsPrefix() {
        return "[" + TS.get().format(new Date()) + "] ";
    }

    private void appendRunLine(String line) {
        logRaw(tsPrefix() + line);
    }

    private void log(String s) {
        logRaw(tsPrefix() + s);
    }

    private void logRaw(String line) {
        if (line == null || line.isEmpty())
            return;
        Log.i(TAG, line);
        synchronized (pendingLogs) {
            pendingLogs.add(line);
            if (logFlushPosted)
                return;
            logFlushPosted = true;
        }
        runOnUiThread(this::flushPendingLogs);
    }

    private void flushPendingLogs() {
        ArrayList<String> batch;
        synchronized (pendingLogs) {
            logFlushPosted = false;
            if (pendingLogs.isEmpty())
                return;
            batch = new ArrayList<>(pendingLogs);
            pendingLogs.clear();
        }
        synchronized (logLines) {
            logLines.addAll(batch);
            trimUiLines();
        }
        logAdapter.notifyDataSetChanged();
        if (!logLines.isEmpty())
            logList.setSelection(logLines.size() - 1);
    }

    private void exportLogToSdcard() {
        runOnUiThread(() -> {
            flushPendingLogs();
            StringBuilder sb = new StringBuilder();
            synchronized (logLines) {
                for (String line : logLines)
                    sb.append(line).append('\n');
            }
            final String uiLog = sb.toString();
            new Thread(() -> {
                try {
                    StringBuilder all = new StringBuilder();
                    try {
                        String raw = shellCommand("cat " + shellQuote(WORK + "/run.log")
                                + " 2>/dev/null", true, true);
                        if (raw != null && !raw.isEmpty())
                            all.append("===== raw run.log =====\n").append(raw);
                        String life = shellCommand("cat /data/local/tmp/cve98260/life-worker.log"
                                + " 2>/dev/null", true, true);
                        if (life != null && !life.isEmpty())
                            all.append("===== raw life-worker.log =====\n").append(life);
                        String plog = shellCommand("cat " + shellQuote(WORK + "/payload.log")
                                + " 2>/dev/null", true, true);
                        if (plog != null && !plog.isEmpty())
                            all.append("===== raw payload.log =====\n").append(plog);
                        String umh = shellCommand("cat /data/local/tmp/w/umh-action.log 2>/dev/null",
                                true, true);
                        if (umh != null && !umh.isEmpty())
                            all.append("===== raw umh-action.log =====\n").append(umh);
                    } catch (Throwable ignored) {
                    }
                    all.append("===== UI log =====\n").append(uiLog);
                    byte[] data = all.toString().getBytes(StandardCharsets.UTF_8);
                    Process p = shellProcess("cat > /sdcard/rootmygalaxy.log");
                    try (OutputStream out = p.getOutputStream()) {
                        out.write(data);
                        out.flush();
                    }
                    int rc = p.waitFor();
                    if (rc == 0)
                        log(t("日誌已匯出到 /sdcard/rootmygalaxy.log",
                                "Log exported to /sdcard/rootmygalaxy.log"));
                    else
                        log(t("日誌匯出失敗 rc=", "Log export failed rc=") + rc);
                } catch (Throwable e) {
                    log(t("日誌匯出失敗：", "Log export failed: ") + e);
                }
            }, "rootmygalaxy-export").start();
        });
    }

    private void copyUiLog() {
        flushPendingLogs();
        if (logLines.isEmpty()) {
            Toast.makeText(this, t("日誌是空的", "Log is empty"), Toast.LENGTH_SHORT).show();
            return;
        }
        StringBuilder sb = new StringBuilder();
        synchronized (logLines) {
            for (String line : logLines)
                sb.append(line).append('\n');
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) {
            Toast.makeText(this, t("剪貼簿無法使用", "Clipboard unavailable"),
                    Toast.LENGTH_SHORT).show();
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText("Root My Galaxy log", sb.toString()));
        Toast.makeText(this, t("已複製 " + logLines.size() + " 行",
                "Copied " + logLines.size() + " lines"), Toast.LENGTH_SHORT).show();
    }

    private void trimUiLines() {
        int excess = logLines.size() - MAX_UI_LINES;
        if (excess > 0)
            logLines.subList(0, excess).clear();
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private final class LogAdapter extends BaseAdapter {
        @Override public int getCount() { return logLines.size(); }

        @Override public Object getItem(int position) { return logLines.get(position); }

        @Override public long getItemId(int position) { return position; }

        @Override public View getView(int position, View convertView, ViewGroup parent) {
            TextView tv;
            if (convertView instanceof TextView) {
                tv = (TextView) convertView;
            } else {
                tv = new TextView(MainActivity.this);
                tv.setTextSize(11.5f);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setBackgroundColor(Color.TRANSPARENT);
                tv.setIncludeFontPadding(false);
                tv.setPadding(dp(4), dp(2), dp(4), dp(2));
                tv.setTextIsSelectable(true);
                tv.setLayoutParams(new AbsListView.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT));
            }
            String line = logLines.get(position);
            tv.setText(line);
            int color = LOG_TEXT;
            String u = line.toUpperCase(Locale.US);
            if (u.contains("FAIL") || u.contains("ERROR") || u.contains("MISMATCH")
                    || u.contains("ABORT") || u.contains("[-]")
                    || line.contains("失敗") || line.contains("錯誤")
                    || line.contains("不符") || line.contains("已中止")
                    || line.contains("無法")) {
                color = LOG_ERROR;
            } else if (u.contains("DONE") || u.contains("COMPLETE")
                    || u.contains("KSU_CHAIN_OK") || u.contains("SU -C ID")
                    || u.contains("GRANTED") || u.contains("READY")
                    || line.contains("完成") || line.contains("已就緒")
                    || line.contains("已授予") || line.contains("已開啟")) {
                color = LOG_SUCCESS;
            } else if (u.contains("[+]") || u.contains("===")) {
                color = LOG_HIGHLIGHT;
            }
            tv.setTextColor(color);
            return tv;
        }
    }

    /** Shizuku IRemoteProcess wrapper. */
    private static final class RemoteProcess extends Process {
        private final IRemoteProcess remote;
        private ParcelFileDescriptor.AutoCloseOutputStream stdin;
        private ParcelFileDescriptor.AutoCloseInputStream stdout;
        private final CountDownLatch exitLatch = new CountDownLatch(1);
        private final AtomicBoolean waiterStarted = new AtomicBoolean();
        private volatile int exitCode;
        private volatile Throwable waitError;
        private volatile boolean hasExit;

        RemoteProcess(IRemoteProcess remote) {
            this.remote = remote;
        }

        private void ensureWaiter() {
            if (!waiterStarted.compareAndSet(false, true))
                return;
            Thread t = new Thread(() -> {
                try {
                    exitCode = remote.waitFor();
                    hasExit = true;
                } catch (Throwable e) {
                    waitError = e;
                } finally {
                    exitLatch.countDown();
                }
            }, "remote-process-wait");
            t.setDaemon(true);
            t.start();
        }

        @Override public synchronized OutputStream getOutputStream() {
            if (stdin == null) {
                try {
                    stdin = new ParcelFileDescriptor.AutoCloseOutputStream(remote.getOutputStream());
                } catch (Throwable t) { throw new RuntimeException("stdin", t); }
            }
            return stdin;
        }

        @Override public synchronized InputStream getInputStream() {
            if (stdout == null) {
                try {
                    stdout = new ParcelFileDescriptor.AutoCloseInputStream(remote.getInputStream());
                } catch (Throwable t) { throw new RuntimeException("stdout", t); }
            }
            return stdout;
        }

        @Override public synchronized InputStream getErrorStream() {
            try {
                return new ParcelFileDescriptor.AutoCloseInputStream(remote.getErrorStream());
            } catch (Throwable t) { throw new RuntimeException("stderr", t); }
        }

        @Override public int waitFor() throws InterruptedException {
            ensureWaiter();
            exitLatch.await();
            Throwable err = waitError;
            if (err != null)
                throw new RuntimeException("waitFor", err);
            return exitCode;
        }

        @Override public boolean waitFor(long timeout, TimeUnit unit)
                throws InterruptedException {
            ensureWaiter();
            return exitLatch.await(timeout, unit);
        }

        @Override public int exitValue() {
            if (hasExit)
                return exitCode;
            try {
                int code = remote.exitValue();
                exitCode = code;
                hasExit = true;
                return code;
            } catch (Throwable t) {
                throw new IllegalThreadStateException("process has not exited");
            }
        }

        @Override public void destroy() {
            try { remote.destroy(); } catch (Throwable ignored) { }
        }
    }
}
