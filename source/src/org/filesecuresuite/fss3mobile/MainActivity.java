package org.filesecuresuite.fss3mobile;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.app.ProgressDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * FSS3 Mobile — a password utility with the look of FSS2 Mobile: two tabs,
 * Encrypt and Decrypt, each on a single screen that holds a message and a
 * file together. Only the credential differs from FSS2: here it is one shared
 * password (AES-256-GCM, Argon2id + HKDF), with two choices — a free password
 * of at least 12 characters, or a generated secure one. No keys, no passphrase.
 * A message or file encrypted here opens on FSS3 desktop and vice versa.
 */
public class MainActivity extends Activity {

    static final String VERSION = "0.5.4";
    private static final int TAB_ENCRYPT = 0, TAB_DECRYPT = 1;

    private static final int RC_UNLOCK = 1, RC_ATTACH = 2, RC_SAVE_ENCRYPT = 3,
            RC_OPEN_DECRYPT = 4, RC_SAVE_DECRYPT = 5;

    // Max size handled on the phone (like the old FSS2 Mobile): 25 MB.
    private static final long MAX_ATTACH = 25L * 1024 * 1024;

    private final Handler main = new Handler(Looper.getMainLooper());

    // Heavy work (reading, Argon2id, AES on up to 25 MB, writing) runs here, never on the screen thread (0.4.8).
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private int lockGen = 0;                 // +1 on every lock: work started before a lock is discarded
    private ProgressDialog busy;
    private interface Work { Object run() throws Exception; }
    private interface Done { void run(Object r) throws Exception; }
    private interface Fail { void run(Exception e); }
    static final String NO_MEMORY = "Not enough memory on this phone for this file. Use File Secure Suite 3 on the computer.";
    private boolean unlocked = false;
    private int tab = TAB_ENCRYPT;

    private TextView lockMessage;
    private LinearLayout content;        // swapped per tab

    // Persisted editable fields (kept across tab switches / re-renders)
    private EditText encPw, decPw, encText, decInput, encResult, decResult;
    private Button decSaveBtn;           // appears after a decrypt that carries file(s)
    private boolean pwVisible = false;

    /** The password field of the current tab (Encrypt and Decrypt keep their own). */
    private EditText pw() {
        if (tab == TAB_ENCRYPT) {
            if (encPw == null) { encPw = new EditText(this); styleField(encPw); }
            return encPw;
        }
        if (decPw == null) { decPw = new EditText(this); styleField(decPw); }
        return decPw;
    }

    // Decrypt: a loaded .fss3 file OR a pasted block — never both (0.3.8)
    private byte[] decFileBytes;
    private String decFileName;
    private Button decLoadBtn, decPasteBtn;
    private boolean decFileMode = false;         // Decrypt: false = Text, true = File (0.4.9)
    private boolean decResultHasText = false;    // the result shows a text (Copy / Share make sense)

    // Encrypt: one optional attachment
    private String encAttachName;
    private byte[] encAttachBytes;

    // Pending transfers between the two file-picker dialogs
    private byte[] pendingEncrypted;             // encrypted bytes waiting to be saved
    private String pendingEncryptedSuggestedName;
    private final List<Object[]> pendingSaves = new ArrayList<>();   // {name, bytes} to save in turn

    // Auto-lock: how long before the app re-locks. 0 = immediately when it leaves the foreground.
    private static final String PREFS = "fss3", KEY_LOCK_MS = "lock_ms", KEY_INTRO = "intro_seen";
    // Same choices in FSS3 Mobile, QRVaultLink Mobile and SonarLink Mobile (0.5.0): the apps work side by side
    // and stay open while in use. One setting for both cases: no touches while open, or away from the app.
    private static final long[] LOCK_MS = {120_000L, 180_000L, 300_000L};
    private static final String[] LOCK_LABELS = {"After 2 minutes", "After 3 minutes", "After 5 minutes"};
    private static final long PICKER_GRACE_MS = 180_000L;   // file picker / share sheet: at least 3 minutes
    private long lockMs = 120_000L;
    private boolean leavingForResult = false;    // true while our own file picker / unlock is on screen
    private boolean showingAbout = false;
    private final Runnable idleLock = () -> {
        if (!unlocked) return;
        if (busy != null) { armIdle(); return; }   // never in the middle of a running job
        lock();
    };

    // Donation (same Lightning address as FSS desktop)
    private static final String LNURL = "lnurl1dp68gurn8ghj7ampd3kx2ar0veekzar0wd5xjtnrd"
            + "akj7tnhv4kxctttdehhwm30d3h82unvwqhk6ctjd9skummcxu6qs3rtcq";

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        // No screenshots, screen recording or preview in the recent apps (0.5.3), as in the old FSS Mobile.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
        lockMs = getSharedPreferences(PREFS, MODE_PRIVATE).getLong(KEY_LOCK_MS, 120_000L);
        // Earlier choices that no longer exist: shorter ones become 2 minutes, longer ones 5 minutes.
        if (lockMs < 120_000L) lockMs = 120_000L;
        if (lockMs > 300_000L) lockMs = 300_000L;
        buildLockScreen();
        receiveIntent(getIntent());
        if (!getSharedPreferences(PREFS, MODE_PRIVATE).getBoolean(KEY_INTRO, false)) showIntro(0, false);
        else requestUnlock();
    }

    // =====================================================================
    // Incoming: "Open with FSS3" (a .fss3 from a chat / e-mail) or
    // "Share -> FSS3" (an encrypted text block or a .fss3 attachment).
    // The encrypted data is only loaded into Decrypt; the password is asked after.
    // =====================================================================
    @Override protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        receiveIntent(i);
    }

    private void receiveIntent(Intent i) {
        if (i == null) return;
        String a = i.getAction();
        boolean got = false;
        try {
            if (Intent.ACTION_VIEW.equals(a) && i.getData() != null) {
                loadDecryptFile(i.getData());     // read in the background, shown when ready
            } else if (Intent.ACTION_SEND.equals(a)) {
                Uri stream = i.getParcelableExtra(Intent.EXTRA_STREAM);
                CharSequence t = i.getCharSequenceExtra(Intent.EXTRA_TEXT);
                if (stream != null) loadDecryptFile(stream);
                else if (t != null && t.toString().trim().length() > 0) got = loadDecryptText(t.toString());
            } else {
                return;                          // normal launch from the home screen
            }
        } catch (Exception e) {
            toast("Could not read what was shared with FSS3.");
        }
        setIntent(new Intent());                 // consume it: never load it twice
        if (!got) return;
        tab = TAB_DECRYPT;
        if (unlocked) showShell();               // otherwise shown right after unlocking
    }

    /** Load a received .fss3 into Decrypt (does not decrypt: the password comes after). Read off the screen thread. */
    private void loadDecryptFile(final Uri uri) {
        if (fileSize(uri) > MAX_ATTACH + 1024 * 1024) { toast(TOO_LARGE); return; }
        final String name = displayName(uri);
        runBusy("Reading the file…", () -> {
            byte[] cont = readAll(uri, MAX_ATTACH + 1024 * 1024);
            Eco.Result eco = null;
            if (!FssCrypto.looksLikeFss3(cont)) {
                // a text file with SonarLink packets or QRVaultLink QR texts
                try {
                    if (cont.length <= Eco.MAX_TEXT) eco = Eco.parse(new String(cont, StandardCharsets.UTF_8));
                } catch (Eco.EcoException e) {
                    throw new FssCrypto.FssException(e.getMessage());
                }
                if (eco == null) {
                    throw new FssCrypto.FssException(cont.length >= 4 && cont[0] == 'F' && cont[1] == 'S'
                            && cont[2] == 'S' && cont[3] == '2'
                            ? "Old FSS2 format: File Secure Suite 3 desktop still opens it (Decrypt)."
                            : "This is not an FSS3 file.");
                }
            }
            return new Object[]{cont, eco};
        }, r -> {
            byte[] cont = (byte[]) ((Object[]) r)[0];
            Eco.Result eco = (Eco.Result) ((Object[]) r)[1];
            if (eco != null) {
                if (eco.container == null) { tab = TAB_DECRYPT; if (unlocked) showShell(); showPlainEco(eco); return; }
                cont = eco.container;
            }
            decFileBytes = cont;
            decFileName = name;
            decFileMode = true;                      // a file opens the File side (a pasted text is kept)
            clearDecResult();
            pendingSaves.clear();
            tab = TAB_DECRYPT;
            if (unlocked) showShell();               // otherwise shown right after unlocking
            toast("File loaded. Enter the password and tap Decrypt.");
        }, this::fileError);
    }

    private static final String TOO_LARGE = "File too large for the phone (max 25 MB). Use File Secure Suite 3 on the computer.";

    /** Put a shared encrypted block into Decrypt (replaces a loaded file). */
    private boolean loadDecryptText(String text) {
        if (!text.contains(FssCrypto.MSG_BEGIN)) {
            Eco.Result eco;
            try {
                eco = Eco.parse(text);
            } catch (Eco.EcoException e) {
                toast(e.getMessage());
                return false;
            }
            if (eco == null) {
                toast("No FSS3 encrypted block in the shared text.");
                return false;
            }
        }
        decFileMode = false;                     // a shared text opens the Text side (a loaded file is kept)
        if (decInput == null) newDecInput();
        decInput.setText(text);
        clearDecResult();
        toast("Encrypted text received. Enter the password and tap Decrypt.");
        return true;
    }

    /** The FSS3 container inside a loaded file: raw binary, or an armored/Base64 text file. */
    private static byte[] containerOf(byte[] data) throws FssCrypto.FssException {
        if (data.length >= 4 && data[0] == 'F' && data[1] == 'S' && data[2] == 'S' && data[3] == '3') return data;
        return containerFromText(new String(data, StandardCharsets.UTF_8));
    }

    /** An FSS3 block or Base64, or the SonarLink packets / QRVaultLink QR text that carry one. */
    private static byte[] containerFromText(String text) throws FssCrypto.FssException {
        if (!text.contains(FssCrypto.MSG_BEGIN)) {
            try {
                Eco.Result eco = Eco.parse(text);
                if (eco != null) {
                    if (eco.container == null) {
                        throw new FssCrypto.FssException("This " + eco.source + " content is not encrypted: there is "
                                + "nothing to decrypt.");
                    }
                    return eco.container;
                }
            } catch (Eco.EcoException e) {
                throw new FssCrypto.FssException(e.getMessage());
            }
        }
        return FssCrypto.fromText(text);
    }

    /** Content of SonarLink or QRVaultLink that was not encrypted: shown (text) or offered to save (file). */
    private void showPlainEco(Eco.Result eco) {
        if (decResult == null) { decResult = new EditText(this); styleField(decResult); multiline(decResult); decResult.setKeyListener(null); }
        if (eco.file) {
            pendingSaves.clear();
            pendingSaves.add(new Object[]{eco.name, eco.plain});
            decResult.setText("Not encrypted (" + eco.source + "): file " + eco.name + " (" + humanSize(eco.plain.length)
                    + "). Tap “Save file” to store it.");
            decResultHasText = false;
        } else {
            decResult.setText(new String(eco.plain, StandardCharsets.UTF_8));
            decResultHasText = true;
        }
        toast("Not encrypted (" + eco.source + "): no password needed.");
        if (unlocked && tab == TAB_DECRYPT) showShell();
    }

    // ---- lifecycle: arm / fire the auto-lock ----
    @Override protected void onStart() { super.onStart(); main.removeCallbacks(idleLock); if (unlocked) armIdle(); }

    @Override protected void onStop() {
        super.onStop();
        if (!unlocked) return;
        // Our own file picker / share sheet: at least 3 minutes; leaving the app: the chosen delay.
        main.postDelayed(idleLock, leavingForResult ? Math.max(lockMs, PICKER_GRACE_MS) : lockMs);
    }

    @Override protected void onResume() { super.onResume(); leavingForResult = false; if (unlocked) armIdle(); }

    @Override public void onUserInteraction() { super.onUserInteraction(); armIdle(); }

    private void armIdle() {
        main.removeCallbacks(idleLock);
        if (unlocked) main.postDelayed(idleLock, lockMs);
    }

    // =====================================================================
    // App lock (device fingerprint / PIN)
    // =====================================================================
    private void buildLockScreen() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER);
        l.setBackgroundColor(navy());
        l.setPadding(dp(32), dp(32), dp(32), dp(32));
        TextView t = tv("FSS3 Mobile", 24, true, Color.WHITE);
        t.setGravity(Gravity.CENTER);
        l.addView(t);
        TextView ver = tv("Version " + VERSION, 12, false, Color.rgb(147, 197, 253));
        ver.setGravity(Gravity.CENTER);
        l.addView(ver);
        lockMessage = tv("Unlock with your fingerprint or screen lock.", 14, false, Color.rgb(147, 197, 253));
        lockMessage.setGravity(Gravity.CENTER);
        lockMessage.setPadding(0, dp(12), 0, dp(20));
        l.addView(lockMessage);
        Button retry = button("Unlock", true);
        retry.setOnClickListener(v -> requestUnlock());
        l.addView(retry, lpMatch());
        setContentView(l);
    }

    private void requestUnlock() {
        if (unlocked) { showShell(); return; }
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        if (km == null || !km.isDeviceSecure()) { unlocked = true; showShell(); return; }
        if (Build.VERSION.SDK_INT >= 30) {
            final int BIO = android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_WEAK;
            final int CRED = android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL;
            android.hardware.biometrics.BiometricManager bm =
                    getSystemService(android.hardware.biometrics.BiometricManager.class);
            boolean hasFingerprint = bm != null
                    && bm.canAuthenticate(BIO) == android.hardware.biometrics.BiometricManager.BIOMETRIC_SUCCESS;
            // With a fingerprint: show it, with a button to use the PIN instead.
            // Without one: go straight to the PIN / pattern / password.
            int auth = hasFingerprint ? (BIO | CRED) : CRED;
            BiometricPrompt bp = new BiometricPrompt.Builder(this)
                    .setTitle("FSS3 Mobile")
                    .setDescription(hasFingerprint ? "Unlock with your fingerprint or screen lock"
                                                   : "Unlock with your screen lock")
                    .setAllowedAuthenticators(auth).build();
            bp.authenticate(new CancellationSignal(), getMainExecutor(),
                    new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) {
                            unlocked = true; main.post(MainActivity.this::showShell);
                        }
                        @Override public void onAuthenticationError(int code, CharSequence msg) {
                            main.post(() -> lockMessage.setText("Locked. Tap Unlock to try again."));
                        }
                    });
        } else {
            // API 26–29: the system screen-lock prompt (fingerprint if set, otherwise PIN / pattern / password).
            leavingForResult = true;
            Intent i = km.createConfirmDeviceCredentialIntent("FSS3 Mobile", "Unlock to use the app");
            if (i != null) startActivityForResult(i, RC_UNLOCK);
            else { unlocked = true; showShell(); }
        }
    }

    private void lock() {
        lockGen++;
        introStep = -1;
        dismissBusy();
        unlocked = false;
        showingAbout = false;
        main.removeCallbacks(idleLock);
        wipeSensitive();
        buildLockScreen();
        lockMessage.setText("Locked. Tap Unlock to continue.");
    }

    /** On lock (manual or automatic) clear every sensitive field so nothing is left for the next person. */
    private void wipeSensitive() {
        clearClipboardIfOurs();
        decFileMode = false;
        decResultHasText = false;
        if (encPw != null) encPw.setText("");
        if (decPw != null) decPw.setText("");
        if (encText != null) encText.setText("");
        if (decInput != null) decInput.setText("");
        if (encResult != null) encResult.setText("");
        if (decResult != null) decResult.setText("");
        encAttachBytes = null; encAttachName = null;
        decFileBytes = null; decFileName = null;
        pendingEncrypted = null; pendingSaves.clear();
        pwVisible = false;
    }

    // =====================================================================
    // Shell: top bar + tabs + content (FSS2 look)
    // =====================================================================
    private void showShell() {
        LinearLayout all = new LinearLayout(this);
        all.setOrientation(LinearLayout.VERTICAL);
        all.setBackgroundColor(paper());

        // top bar
        LinearLayout bar = new LinearLayout(this);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(18), dp(12), dp(10), dp(4));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        LinearLayout nameRow = new LinearLayout(this);
        nameRow.setOrientation(LinearLayout.HORIZONTAL);
        TextView appName = tv("FSS3 Mobile", 21, true, navy());
        TextView ver = tv("  v" + VERSION, 12, false, muted());
        nameRow.addView(appName);
        nameRow.addView(ver);
        fitTitle(nameRow, appName, ver);
        titles.addView(nameRow);
        titles.addView(tv("Encrypt text and files", 12, false, muted()));
        bar.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button aboutB = headerButton("About");
        aboutB.setOnClickListener(v -> showAbout());
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        alp.setMargins(dp(6), 0, dp(6), 0);
        bar.addView(aboutB, alp);
        Button lockB = headerButton("Lock");
        lockB.setOnClickListener(v -> lock());
        bar.addView(lockB);
        all.addView(bar);

        // tabs
        LinearLayout tabs = new LinearLayout(this);
        tabs.setPadding(dp(10), dp(4), dp(10), dp(6));
        String[] names = {"Encrypt", "Decrypt"};
        for (int i = 0; i < names.length; i++) {
            final int id = i;
            Button t = new Button(this);
            t.setText(names[i]);
            t.setAllCaps(false);
            t.setTextSize(14);
            t.setMaxLines(1);
            t.setTextColor(i == tab ? Color.WHITE : navy());
            t.setBackground(round(i == tab ? accent() : Color.WHITE, 14, i == tab ? 0 : border()));
            t.setStateListAnimator(null);
            t.setOnClickListener(v -> { tab = id; showShell(); });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(44), 1f);
            lp.setMargins(dp(3), 0, dp(3), 0);
            tabs.addView(t, lp);
        }
        all.addView(tabs);

        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), dp(6), dp(16), dp(30));
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackgroundColor(paper());
        sv.addView(content);
        all.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        setContentView(all);
        showingAbout = false;
        if (tab == TAB_ENCRYPT) buildEncrypt(); else buildDecrypt();
        armIdle();
    }

    // =====================================================================
    // Password card (both tabs) — two choices only
    // =====================================================================
    private View passwordCard() {
        LinearLayout c = card();
        c.addView(label("Password"));
        boolean enc = tab == TAB_ENCRYPT;
        c.addView(note(enc
                ? "If you send the password to the recipient, always use a secure channel, never the "
                  + "chat that carries the encrypted text. Use at least 12 characters, or generate a strong one."
                : "Enter the password. It is never stored on this device."));
        final EditText f = pw();
        applyPwInputType(f);
        f.setHint("Password");
        detach(f);
        c.addView(f, lpMatch());
        LinearLayout row = equalRow();
        Button show = button(pwVisible ? "Hide" : "Show", false);
        show.setOnClickListener(v -> { pwVisible = !pwVisible; showShell(); });
        Button gen = button("Generate", false);
        gen.setOnClickListener(v -> {
            f.setText(FssCrypto.generateCharacters());
            pwVisible = true;
            toast("Generated — write it down, it is not stored.");
            showShell();
        });
        Button clr = button("Clear", false);
        clr.setOnClickListener(v -> { f.setText(""); f.requestFocus(); });
        row.addView(show, weight());
        if (enc) row.addView(gen, weight());    // Decrypt: only Show and Clear (no generator)
        row.addView(clr, weight());
        c.addView(row);
        return c;
    }

    private void applyPwInputType(EditText f) {
        int sel = f.getSelectionEnd();
        f.setInputType(InputType.TYPE_CLASS_TEXT
                | (pwVisible ? InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                             : InputType.TYPE_TEXT_VARIATION_PASSWORD));
        f.setTypeface(Typeface.DEFAULT);
        if (sel >= 0) f.setSelection(Math.min(sel, f.length()));
    }

    private boolean passwordOk() {
        try { FssCrypto.checkPasswordPolicy(pw().getText().toString()); return true; }
        catch (FssCrypto.FssException e) { toast(e.getMessage()); return false; }
    }

    // =====================================================================
    // Encrypt tab — message and/or one file on a single screen
    // =====================================================================
    private void buildEncrypt() {
        header("Encrypt", "Write a message, attach a file, or both, then encrypt with a password.");

        LinearLayout msg = card();
        msg.addView(label("Message"));
        if (encText == null) { encText = new EditText(this); styleField(encText); multiline(encText); }
        encText.setHint("Write a message, or leave it empty to send only a file");
        detach(encText);
        msg.addView(encText, lpMatch());
        content.addView(msg);

        LinearLayout att = card();
        att.addView(label("Attachment (optional)"));
        if (encAttachBytes == null) {
            att.addView(note("One file, up to 25 MB. To send only the file, leave the message empty. A message with a file is "
                    + "saved together in one .fss3."));
            Button pick = button("Attach a file", false);
            pick.setOnClickListener(v -> pickFile(RC_ATTACH));
            att.addView(pick, lpMatch());
        } else {
            att.addView(tv(encAttachName + "  (" + humanSize(encAttachBytes.length) + ")", 14, true, ink()));
            Button rm = button("Remove file", false);
            rm.setOnClickListener(v -> { encAttachBytes = null; encAttachName = null; showShell(); });
            att.addView(rm, lpMatch());
        }
        content.addView(att);

        content.addView(passwordCard());

        Button enc = button("Encrypt", true);
        enc.setOnClickListener(v -> doEncrypt());
        content.addView(enc, lpMatchTop(10));

        LinearLayout rc = card();
        rc.addView(label("Encrypted result"));
        if (encResult == null) { encResult = new EditText(this); styleField(encResult); multiline(encResult); encResult.setKeyListener(null); }
        encResult.setHint("");
        detach(encResult);
        rc.addView(encResult, lpMatch());
        LinearLayout row = equalRow();
        Button copy = button("Copy", false);
        copy.setOnClickListener(v -> copyToClipboard(encResult.getText().toString(), false));
        Button share = button("Share", false);
        share.setOnClickListener(v -> shareText(encResult.getText().toString()));
        Button clr = button("Clear", false);
        clr.setOnClickListener(v -> { encText.setText(""); encResult.setText("");
            encAttachBytes = null; encAttachName = null; showShell(); });
        row.addView(copy, weight()); row.addView(share, weight()); row.addView(clr, weight());
        rc.addView(row);
        content.addView(rc);
        addClearAll();
    }

    /** Last button of both tabs (0.5.2): empties everything on the page, password included. */
    private void addClearAll() {
        final boolean enc = tab == TAB_ENCRYPT;
        Button all = button("Clear all", false);
        all.setOnClickListener(v -> { if (enc) clearEncryptPage(); else clearDecryptPage(); showShell(); toast("Page cleared."); });
        content.addView(all, lpMatchTop(14));
        content.addView(note(enc
                ? "Clears the message, the file, the password and the result on this page. Saved files are not deleted."
                : "Clears the encrypted text or file, the password and the result on this page. Saved files are not deleted."));
    }

    private void clearEncryptPage() {
        if (encText != null) encText.setText("");
        if (encPw != null) encPw.setText("");
        if (encResult != null) encResult.setText("");
        encAttachBytes = null; encAttachName = null;
        pendingEncrypted = null; pendingEncryptedSuggestedName = null;
        pwVisible = false;
    }

    private void clearDecryptPage() {
        if (decInput != null) decInput.setText("");
        if (decPw != null) decPw.setText("");
        decFileBytes = null; decFileName = null;
        clearDecResult();
        pwVisible = false;
    }

    private void doEncrypt() {
        if (!passwordOk()) return;
        final String pw = encPw.getText().toString();
        final String text = encText.getText().toString();
        final boolean hasText = !text.trim().isEmpty();
        final boolean hasFile = encAttachBytes != null;
        if (!hasText && !hasFile) { toast("Write a message or attach a file first."); return; }
        final String attName = encAttachName;
        final byte[] attBytes = encAttachBytes;
        runBusy("Encrypting…", () -> {
            if (hasFile) {
                if (hasText) {
                    byte[] pm = FssCrypto.packMessage(text, new String[]{attName}, new byte[][]{attBytes});
                    return new Object[]{FssCrypto.encryptWithPassword(pm, FssCrypto.CONTENT_MESSAGE, pw),
                            "message_" + stamp() + ".fss3"};
                }
                byte[] pf = FssCrypto.packFile(attName, attBytes);
                return new Object[]{FssCrypto.encryptWithPassword(pf, FssCrypto.CONTENT_FILE, pw),
                        attName + "_" + stamp() + ".fss3"};
            }
            byte[] cont = FssCrypto.encryptWithPassword(text.getBytes(StandardCharsets.UTF_8), FssCrypto.CONTENT_TEXT, pw);
            return FssCrypto.toArmor(cont);
        }, r -> {
            if (r instanceof String) {
                encResult.setText((String) r);
                toast("Encrypted — tap Copy to copy it.");
            } else {
                pendingEncrypted = (byte[]) ((Object[]) r)[0];
                pendingEncryptedSuggestedName = (String) ((Object[]) r)[1];
                createFile(RC_SAVE_ENCRYPT, pendingEncryptedSuggestedName);
            }
        }, this::fileError);
    }

    // =====================================================================
    // Decrypt tab — paste a block, or open a .fss3 file
    // =====================================================================
    private void buildDecrypt() {
        header("Decrypt", "Choose what you received, enter the password and decrypt.");
        if (decInput == null) newDecInput();
        if (decResult == null) { decResult = new EditText(this); styleField(decResult); multiline(decResult); decResult.setKeyListener(null); }

        // What to decrypt: a text or a file — one at a time (0.4.9)
        LinearLayout what = card();
        what.addView(label("What to decrypt"));
        LinearLayout pick = equalRow();
        Button tText = button("📝  Text", !decFileMode);
        Button tFile = button("📎  File", decFileMode);
        tText.setOnClickListener(v -> { if (decFileMode) { decFileMode = false; clearDecResult(); showShell(); } });
        tFile.setOnClickListener(v -> { if (!decFileMode) { decFileMode = true; clearDecResult(); showShell(); } });
        pick.addView(tText, weight()); pick.addView(tFile, weight());
        what.addView(pick);
        content.addView(what);

        if (decFileMode) {
            LinearLayout file = card();
            file.addView(label("Encrypted file (.fss3)"));
            if (decFileBytes == null) {
                file.addView(note("Open a .fss3 you received. If it carries a message, the message is inside the file."));
                decLoadBtn = button("Load a .fss3 file", false);
                decLoadBtn.setOnClickListener(v -> pickFile(RC_OPEN_DECRYPT));
                file.addView(decLoadBtn, lpMatch());
                file.addView(note("Received in a chat as a document? WhatsApp keeps it in Download or in "
                        + "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Documents, Telegram in Download/Telegram. "
                        + "In the file picker look also under Recent or Downloads. FSS3 recognizes the file by its "
                        + "content, whatever its name."));
            } else {
                decLoadBtn = null;
                file.addView(tv(decFileName + "  (" + humanSize(decFileBytes.length) + ")", 14, true, ink()));
                LinearLayout fr = equalRow();
                Button other = button("Choose another…", false);
                other.setOnClickListener(v -> pickFile(RC_OPEN_DECRYPT));
                Button rm = button("Remove", false);
                rm.setOnClickListener(v -> { decFileBytes = null; decFileName = null; clearDecResult(); showShell(); });
                fr.addView(other, weight()); fr.addView(rm, weight());
                file.addView(fr);
            }
            file.addView(warning("FSS does not scan files for viruses: open only files you expected."));
            content.addView(file);
        } else {
            decLoadBtn = null;
            LinearLayout txt = card();
            txt.addView(label("Encrypted text"));
            txt.addView(note("An FSS3 block copied from a chat or an e-mail. SonarLink packets and the text of "
                    + "QRVaultLink QR codes work too."));
            decInput.setHint("Paste the encrypted block here");
            decInput.setEnabled(true);
            decInput.setAlpha(1f);
            detach(decInput);
            txt.addView(decInput, lpMatch());
            LinearLayout row = equalRow();
            decPasteBtn = button("Paste", false);
            decPasteBtn.setOnClickListener(v -> decInput.setText(clipboardText()));
            Button clr = button("Clear", false);
            clr.setOnClickListener(v -> { decInput.setText(""); clearDecResult(); showShell(); });
            row.addView(decPasteBtn, weight()); row.addView(clr, weight());
            txt.addView(row);
            content.addView(txt);
        }

        // Password, asked after the encrypted data is in place
        content.addView(passwordCard());

        Button decBtn = button("Decrypt", true);
        decBtn.setOnClickListener(v -> doDecrypt());
        content.addView(decBtn, lpMatchTop(10));

        // Result: shown only after decrypting, with the buttons that fit what came out
        boolean hasResult = decResult.getText().length() > 0 || !pendingSaves.isEmpty();
        decSaveBtn = button("Save file", true);
        decSaveBtn.setOnClickListener(v -> saveNext());
        if (hasResult) {
            LinearLayout rc = card();
            rc.addView(label("Decrypted result"));
            decResult.setHint("");
            detach(decResult);
            rc.addView(decResult, lpMatch());
            LinearLayout row2 = equalRow();
            if (decResultHasText) {
                Button copy = button("Copy", false);
                copy.setOnClickListener(v -> copyToClipboard(decResult.getText().toString(), true));
                Button share = button("Share", false);
                share.setOnClickListener(v -> shareText(decResult.getText().toString()));
                row2.addView(copy, weight()); row2.addView(share, weight());
            }
            Button clr = button("Clear", false);     // only the result: the text or file and the password stay (0.5.2)
            clr.setOnClickListener(v -> { clearDecResult(); showShell(); });
            row2.addView(clr, weight());
            rc.addView(row2);
            rc.addView(decSaveBtn, lpMatch());
            content.addView(rc);
        }
        updateDecSave();
        addClearAll();
    }

    /** Clears the decrypted result (text and files still to save). */
    private void clearDecResult() {
        if (decResult != null) decResult.setText("");
        decResultHasText = false;
        pendingSaves.clear();
    }

    private void newDecInput() {
        decInput = new EditText(this);
        styleField(decInput);
        multiline(decInput);
        decInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence c, int s, int n, int a) { }
            @Override public void onTextChanged(CharSequence c, int s, int b, int n) { }
            @Override public void afterTextChanged(Editable e) { refreshDecSources(); }
        });
    }

    /** Text and file are alternatives: with a pasted block, loading a file is disabled. */
    private void refreshDecSources() {
        // 0.4.9: text and file are chosen with the Text / File buttons, nothing to disable here
    }

    /** Show/hide the "Save file" button under the decrypted result, naming the next file. */
    private void updateDecSave() {
        if (decSaveBtn == null) return;
        int n = pendingSaves.size();
        if (n == 0) { decSaveBtn.setVisibility(View.GONE); return; }
        decSaveBtn.setVisibility(View.VISIBLE);
        String name = (String) pendingSaves.get(0)[0];
        decSaveBtn.setText(n == 1 ? "Save file: " + name : "Save file " + name + "  (" + n + " left)");
    }

    private void doDecrypt() {
        boolean hasFile = decFileMode;
        if (hasFile && decFileBytes == null) { toast("Load a .fss3 file first."); return; }
        String text = hasFile ? "" : decInput.getText().toString();
        if (!hasFile && text.trim().isEmpty()) { toast("Paste the encrypted block first."); return; }
        if (!hasFile && !text.contains(FssCrypto.MSG_BEGIN)) {
            try {
                Eco.Result eco = Eco.parse(text);
                if (eco != null && eco.container == null) { showPlainEco(eco); return; }
            } catch (Eco.EcoException e) {
                toast(e.getMessage());
                return;
            }
        }
        if (!passwordOk()) return;
        final byte[] fileBytes = decFileBytes;
        final String pw = decPw.getText().toString();
        runBusy("Decrypting…", () -> {
            byte[] container = hasFile ? containerOf(fileBytes) : containerFromText(text);
            if (container.length >= 4 && container[0] == 'F' && container[1] == 'S' && container[2] == 'S'
                    && container[3] == '2') {
                throw new FssCrypto.FssException("Old FSS2 format: File Secure Suite 3 desktop still opens it (Decrypt).");
            }
            return unpackDecrypted(FssCrypto.decrypt(container, pw));
        }, r -> showDecrypted((Object[]) r), e -> {
            if (e instanceof FssCrypto.WrongSecret) {
                toast(hasFile ? "Wrong password for this file."
                              : "Wrong password, or this block is not for this password.");
            } else {
                fileError(e);
            }
        });
    }

    /** Off the screen thread: {type, text} or {type, text, names[], datas[]} ready to show. */
    private static Object[] unpackDecrypted(Object[] r) throws FssCrypto.FssException {
        int ct = (Integer) r[0];
        byte[] plain = (byte[]) r[1];
        if (ct == FssCrypto.CONTENT_TEXT) return new Object[]{ct, new String(plain, StandardCharsets.UTF_8)};
        if (ct == FssCrypto.CONTENT_FILE) {
            Object[] nf = FssCrypto.unpackFile(plain);
            return new Object[]{ct, "", new String[]{(String) nf[0]}, new byte[][]{(byte[]) nf[1]}};
        }
        if (ct == FssCrypto.CONTENT_MESSAGE) {
            Object[] m = FssCrypto.unpackMessage(plain);
            return new Object[]{ct, m[0], m[1], m[2]};
        }
        return new Object[]{ct};
    }

    /** On the screen thread: show what was decrypted. */
    private void showDecrypted(Object[] d) {
        int ct = (Integer) d[0];
        decResultHasText = ct == FssCrypto.CONTENT_TEXT || ct == FssCrypto.CONTENT_MESSAGE;
        if (ct == FssCrypto.CONTENT_TEXT) {
            pendingSaves.clear();
            decResult.setText((String) d[1]);
            toast("Decrypted.");
        } else if (ct == FssCrypto.CONTENT_FILE) {
            String name = ((String[]) d[2])[0];
            byte[] data = ((byte[][]) d[3])[0];
            pendingSaves.clear();
            pendingSaves.add(new Object[]{name, data});
            decResult.setText("File: " + name + " (" + humanSize(data.length) + "). Tap “Save file” to store it.");
            updateDecSave();
            toast("Decrypted. Tap Save file to store it.");
        } else if (ct == FssCrypto.CONTENT_MESSAGE) {
            String msgText = (String) d[1];
            String[] names = (String[]) d[2];
            byte[][] datas = (byte[][]) d[3];
            pendingSaves.clear();
            StringBuilder sb = new StringBuilder();
            sb.append(msgText.isEmpty() ? "(no message text)" : msgText);
            sb.append("\n\n— ").append(names.length).append(names.length == 1 ? " attached file:" : " attached files:");
            for (int i = 0; i < names.length; i++) {
                sb.append("\n• ").append(names[i]).append("  (").append(humanSize(datas[i].length)).append(")");
                pendingSaves.add(new Object[]{names[i], datas[i]});
            }
            decResult.setText(sb.toString());
            updateDecSave();
            toast("Decrypted. Tap Save file to store the attachment" + (pendingSaves.size() > 1 ? "s." : "."));
        } else {
            decResult.setText("This content type is not supported on mobile. Open it on FSS desktop.");
        }
        showShell();                             // the result card appears with the buttons that fit
    }

    private void saveNext() {
        if (pendingSaves.isEmpty()) return;
        Object[] next = pendingSaves.get(0);
        createFile(RC_SAVE_DECRYPT, (String) next[0]);
    }

    // =====================================================================
    // About
    // =====================================================================
    private void showAbout() {
        showingAbout = true;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(18), dp(16), dp(18), dp(30));
        box.setBackgroundColor(paper());

        Button back = smallButton("← Back");
        back.setOnClickListener(v -> showShell());
        box.addView(back, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        box.addView(tv("About", 26, true, navy()));
        box.addView(tv("FSS3 Mobile " + VERSION, 14, false, muted()));
        TextView desc = tv("FSS3 Mobile - private messages and files protected with a password, to send through "
                + "any chat or e-mail. A companion to File Secure Suite 3, QRVaultLink and SonarLink.", 15, true, ink());
        desc.setPadding(0, dp(12), 0, dp(8));
        box.addView(desc);
        // ---- Auto-lock setting ----
        box.addView(tv("Security lock", 17, true, navy()));
        box.addView(tv("The app locks itself after this time without touches, or after you leave it, and asks again "
                + "for your fingerprint or screen lock.", 13, false, muted()));
        final Spinner sp = new Spinner(this);
        ArrayAdapter<String> ad = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, LOCK_LABELS);
        ad.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        sp.setAdapter(ad);
        sp.setSelection(lockIndex());
        sp.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> p, View v, int pos, long id) {
                lockMs = LOCK_MS[pos];
                getSharedPreferences(PREFS, MODE_PRIVATE).edit().putLong(KEY_LOCK_MS, lockMs).apply();
                armIdle();
            }
            @Override public void onNothingSelected(AdapterView<?> p) { }
        });
        LinearLayout spBox = new LinearLayout(this);
        spBox.setBackground(round(Color.WHITE, 12, border()));
        spBox.setPadding(dp(6), dp(2), dp(6), dp(2));
        spBox.addView(sp, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48)));
        box.addView(spBox, lpMatch());
        box.addView(space(16));

        // ---- Lightning donation ----
        box.addView(tv("Features", 17, true, navy()));
        box.addView(tv("• Encrypt: a message, a file up to 25 MB, or both together. A message alone becomes a block of "
                + "text to copy into a chat; with a file you save one .fss3 to send (leave the message empty to send "
                + "only the file)\n"
                + "• Decrypt: choose Text (paste an encrypted block) or File (load a .fss3), then the password\n"
                + "• Opens also the text of QRVaultLink QR codes copied from any QR reader and SonarLink packets "
                + "copied from a sound receiver\n"
                + "• Open with / Share: a .fss3 received in a chat, or an encrypted text, goes straight to Decrypt",
                14, false, ink()));
        box.addView(space(14));
        box.addView(tv("Security", 17, true, navy()));
        box.addView(tv("• FSS3 format of File Secure Suite 3: Argon2id + HKDF-SHA-256 + AES-256-GCM, password only; "
                + "your own password (12 to 128 characters) or one generated by the app\n"
                + "• No keys and no contacts: what you encrypt opens anywhere with the same password (File Secure "
                + "Suite 3, QRVaultLink, SonarLink)\n"
                + "• App lock with fingerprint / face / PIN; passwords, messages and files are never saved\n"
                + "• Screenshots and screen recording are blocked, and the recent apps show no preview\n"
                + "• Copied decrypted text is removed from the clipboard after 15 seconds\n"
                + "• No Internet permission, nothing backed up", 14, false, ink()));
        box.addView(space(14));
        box.addView(tv("Limitations", 17, true, navy()));
        box.addView(tv("• Files up to 25 MB on the phone: larger ones with File Secure Suite 3 on the computer\n"
                + "• Send .fss3 files as documents / files\n"
                + "• A forgotten password cannot be recovered: there is no backdoor and no master key\n"
                + "• The password can be communicated to the recipient, but always through a secure channel, never "
                + "together with the encrypted text or file\n"
                + "• Content encrypted with keys or in the old FSS1 / FSS2 formats opens only in File Secure Suite 3 "
                + "desktop", 14, false, ink()));
        box.addView(space(14));
        box.addView(tv("A note on responsible use", 17, true, navy()));
        box.addView(tv("FSS3 Mobile is a neutral tool, like a lock or a pen: it can be used well or poorly, and that "
                + "choice belongs entirely to the person using it. It exists to protect privacy, not to enable harm. "
                + "Please use it responsibly and lawfully. As open-source software, it is provided as-is, without "
                + "warranty, and its author accepts no liability for how others choose to use it.", 14, false, muted()));
        box.addView(space(14));
        box.addView(tv("Support the project with a Lightning Network donation", 17, true, navy()));
        LinearLayout don = new LinearLayout(this);
        don.setOrientation(LinearLayout.VERTICAL);
        don.setGravity(Gravity.CENTER_HORIZONTAL);
        don.setBackground(round(Color.WHITE, 16, border()));
        don.setPadding(dp(14), dp(12), dp(14), dp(12));
        final ImageView qr = new ImageView(this);
        qr.setAdjustViewBounds(true);
        qr.setContentDescription("Lightning donation QR code");
        don.addView(qr, new LinearLayout.LayoutParams(dp(200), dp(200)));
        new Thread(() -> {
            try {
                final Bitmap bm = Qr.encode(LNURL, 600);
                main.post(() -> qr.setImageBitmap(bm));
            } catch (Exception ignored) { /* the address below still works */ }
        }).start();
        TextView addr = tv(LNURL, 11, false, ink());
        addr.setTypeface(Typeface.MONOSPACE);
        addr.setTextIsSelectable(true);
        addr.setPadding(0, dp(8), 0, dp(4));
        don.addView(addr);
        Button copyLn = button("Copy Lightning address", false);
        copyLn.setOnClickListener(v -> copyToClipboard(LNURL, false));
        don.addView(copyLn, lpMatch());
        box.addView(don, lpMatch());
        box.addView(space(14));
        box.addView(tv("Open source and licenses", 17, true, navy()));
        box.addView(tv("FSS3 Mobile \u00A9 2025-2026, released under the MIT License. FSS3 password mode of File "
                + "Secure Suite 3 (MIT).\n"
                + "QR codes: ZXing core 3.5.3 \u00A9 ZXing authors, Apache License 2.0.\n"
                + "Argon2id and HKDF: Bouncy Castle \u00A9 The Legion of the Bouncy Castle Inc., MIT License.\n"
                + "Guide and source code: github.com/marianopeluso/FSS3-Mobile\n"
                + "FSS3 format: github.com/marianopeluso/FileSecureSuite", 14, false, ink()));
        Button mit = button("MIT License", false);
        mit.setOnClickListener(v -> showLicense("MIT License", R.raw.license_mit));
        box.addView(mit, lpMatch());
        Button apache = button("Apache 2.0 (ZXing)", false);
        apache.setOnClickListener(v -> showLicense("Apache License 2.0 \u2014 ZXing", R.raw.license_zxing_apache2));
        box.addView(apache, lpMatch());
        Button bc = button("MIT License (Bouncy Castle)", false);
        bc.setOnClickListener(v -> showLicense("MIT License \u2014 Bouncy Castle", R.raw.license_bouncycastle));
        box.addView(bc, lpMatch());
        Button intro = button("Show the introduction again", false);
        intro.setOnClickListener(v -> showIntro(0, true));
        box.addView(intro, lpMatch());

        // ---- RESET APP ----
        box.addView(space(18));
        Button reset = button("RESET APP", false);
        reset.setTextColor(Color.rgb(185, 28, 28));
        reset.setOnClickListener(v -> resetApp());
        box.addView(reset, lpMatch());
        box.addView(tv("The app starts again as new. No data is ever saved on the phone.", 12, false, muted()));

        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackgroundColor(paper());
        sv.addView(box);
        setContentView(sv);
    }

    private void showLicense(String title, int rawId) {
        String text;
        try (InputStream in = getResources().openRawResource(rawId)) {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[8192]; int n;
            while ((n = in.read(buf)) > 0 && bo.size() < 256 * 1024) bo.write(buf, 0, n);
            text = new String(bo.toByteArray(), StandardCharsets.UTF_8);
        } catch (Exception e) {
            text = "License text not available.";
        }
        TextView t = tv(text, 11, false, ink());
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        t.setPadding(dp(18), dp(10), dp(18), dp(10));
        ScrollView sv = new ScrollView(this);
        sv.addView(t);
        new AlertDialog.Builder(this).setTitle(title).setView(sv).setPositiveButton("Close", null).show();
    }

    // ---- Introduction: at the first start (before the lock) and from About, as in QRVaultLink and SonarLink ----
    private static final String[][] INTRO = {
            {"Welcome to FSS3 Mobile",
                    "Encrypt messages and files with a password and send them through any chat or e-mail. What you "
                            + "encrypt opens with File Secure Suite 3 on the computer, and with QRVaultLink and "
                            + "SonarLink.\n\nNo account, no server, no Internet permission. Nothing is saved on the phone."},
            {"One password, no keys",
                    "FSS3 format of File Secure Suite 3 (Argon2id + AES-256-GCM).\n\n"
                            + "Use your own password (12 to 128 characters) or let the app generate one. The "
                            + "receiver opens it with the same password.\n\nNo keys and no contacts to manage."},
            {"Encrypt and Decrypt",
                    "• Encrypt: write a message, attach a file (up to 25 MB), or both. A message alone becomes a "
                            + "block of text to copy into a chat; with a file you save one .fss3 to send.\n"
                            + "• Decrypt: choose Text (paste the block) or File (load the .fss3), then enter the password."},
            {"Stay safe",
                    "• Send the password only through a secure channel, never together with the encrypted text or file.\n"
                            + "• A forgotten password cannot be recovered.\n"
                            + "• Send .fss3 files as documents / files.\n"
                            + "• The app locks itself after 2 minutes without touches (you can change it in About): "
                            + "locking clears everything in it."}};
    private int introStep = -1;                  // >= 0 while the introduction is on screen
    private boolean introFromAbout;

    private void showIntro(final int step, final boolean fromAbout) {
        introStep = step;
        introFromAbout = fromAbout;
        showingAbout = false;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(22), dp(16), dp(22), dp(30));
        box.setBackgroundColor(paper());
        box.addView(space(30));
        StringBuilder dots = new StringBuilder();
        for (int i = 0; i < INTRO.length; i++) dots.append(i == step ? "● " : "○ ");
        TextView d = tv(dots.toString().trim(), 16, true, navy());
        d.setGravity(Gravity.CENTER);
        box.addView(d);
        TextView t = tv(INTRO[step][0], 24, true, navy());
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(14), 0, dp(14));
        box.addView(t);
        box.addView(tv(INTRO[step][1], 16, false, ink()));
        box.addView(space(24));
        final boolean last = step == INTRO.length - 1;
        Button next = button(last ? (fromAbout ? "Done" : "Get started") : "Next", true);
        next.setOnClickListener(v -> { if (!last) showIntro(step + 1, fromAbout); else endIntro(); });
        box.addView(next, lpMatch());
        if (!last) {
            Button skip = button(fromAbout ? "Close" : "Skip", false);
            skip.setOnClickListener(v -> endIntro());
            box.addView(skip, lpMatch());
        }
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackgroundColor(paper());
        sv.addView(box);
        setContentView(sv);
    }

    private void endIntro() {
        boolean fromAbout = introFromAbout;
        introStep = -1;
        if (fromAbout) { showAbout(); return; }
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putBoolean(KEY_INTRO, true).apply();
        buildLockScreen();
        requestUnlock();
    }

    @Override public void onBackPressed() {
        if (introStep > 0) { showIntro(introStep - 1, introFromAbout); return; }
        if (introStep == 0) { endIntro(); return; }
        if (showingAbout && unlocked) { showShell(); return; }
        super.onBackPressed();
    }

    /** RESET APP: the app starts again as new. Only the lock delay is stored: nothing else exists to delete. */
    private void resetApp() {
        LinearLayout b = new LinearLayout(this);
        b.setOrientation(LinearLayout.VERTICAL);
        b.setPadding(dp(20), dp(8), dp(20), 0);
        b.addView(tv("The app starts again as new: the lock delay goes back to 2 minutes, the introduction is shown "
                + "again and every field is cleared. "
                + "FSS3 Mobile never saves messages, files or passwords, so there is nothing else to delete. Files "
                + "you saved elsewhere are not touched.", 14, false, ink()));
        final EditText x = new EditText(this);
        x.setHint("Type RESET");
        x.setSingleLine(true);
        x.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        b.addView(x, lpMatch());
        new AlertDialog.Builder(this)
                .setTitle("RESET APP")
                .setView(b)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Reset", (d, w) -> {
                    if (!"RESET".equals(x.getText().toString().trim().toUpperCase(Locale.ROOT))) {
                        toast("Confirmation did not match.");
                        return;
                    }
                    getSharedPreferences(PREFS, MODE_PRIVATE).edit().clear().commit();
                    lockMs = 120_000L;
                    deleteChildren(getCacheDir());
                    ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("", ""));
                    lock();
                    lockMessage.setText("The app was reset. Tap Unlock to start again.");
                    toast("The app was reset.");
                })
                .show();
    }

    private static void deleteChildren(java.io.File dir) {
        java.io.File[] list = dir == null ? null : dir.listFiles();
        if (list == null) return;
        for (java.io.File f : list) {
            if (f.isDirectory()) deleteChildren(f);
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    private int lockIndex() {
        for (int i = 0; i < LOCK_MS.length; i++) if (LOCK_MS[i] == lockMs) return i;
        return 0;   // default: 2 minutes
    }

    private View space(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, dp(h)));
        return v;
    }

    // =====================================================================
    // Background work with a small "please wait" window (0.4.8)
    // =====================================================================
    private void runBusy(String msg, Work work, Done done, Fail fail) {
        final int gen = lockGen;
        dismissBusy();
        final ProgressDialog pd = new ProgressDialog(this);
        pd.setMessage(msg);
        pd.setCancelable(false);
        pd.show();
        busy = pd;
        worker.submit(() -> {
            Object r = null;
            Exception err = null;
            try {
                r = work.run();
            } catch (Exception e) {
                err = e;
            } catch (OutOfMemoryError e) {
                err = new FssCrypto.FssException(NO_MEMORY);
            }
            final Object fr = r;
            final Exception fe = err;
            main.post(() -> {
                try { pd.dismiss(); } catch (Exception ignored) { }
                if (busy == pd) busy = null;
                if (isFinishing() || isDestroyed()) return;
                if (gen != lockGen) return;          // locked meanwhile: the result is dropped
                try {
                    if (fe != null) fail.run(fe); else done.run(fr);
                } catch (Exception e) {
                    fail.run(e);
                } catch (OutOfMemoryError e) {
                    toast(NO_MEMORY);
                }
            });
        });
    }

    private void dismissBusy() {
        if (busy != null) {
            try { busy.dismiss(); } catch (Exception ignored) { }
            busy = null;
        }
    }

    /** Default error message for file work. */
    private void fileError(Exception e) {
        if (e instanceof FssCrypto.FssException) toast(e.getMessage());
        else toast("Could not read or write the file.");
    }

    // =====================================================================
    // File pickers
    // =====================================================================
    private void pickFile(int rc) {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("*/*");
        leavingForResult = true;
        startActivityForResult(i, rc);
    }

    private void createFile(int rc, String name) {
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("application/octet-stream");
        i.putExtra(Intent.EXTRA_TITLE, name);
        leavingForResult = true;
        startActivityForResult(i, rc);
    }

    @Override protected void onActivityResult(int rc, int res, Intent data) {
        super.onActivityResult(rc, res, data);
        if (rc == RC_UNLOCK) {
            if (res == Activity.RESULT_OK) { unlocked = true; showShell(); }
            else if (lockMessage != null) lockMessage.setText("Locked. Tap Unlock to try again.");
            return;
        }
        if (res != Activity.RESULT_OK || data == null || data.getData() == null) {
            if (rc == RC_SAVE_DECRYPT) pendingSaves.clear();   // user cancelled a save
            return;
        }
        if (!unlocked) {                         // locked while the picker was open: everything was cleared
            toast("The app was locked. Unlock and try again.");
            return;
        }
        final Uri uri = data.getData();
        if (rc == RC_ATTACH) {
            if (fileSize(uri) > MAX_ATTACH) { toast(TOO_LARGE); return; }
            final String name = displayName(uri);
            runBusy("Reading the file…", () -> readAll(uri, MAX_ATTACH), r -> {
                encAttachBytes = (byte[]) r;
                encAttachName = name;
                showShell();
            }, this::fileError);
        } else if (rc == RC_SAVE_ENCRYPT) {
            final byte[] out = pendingEncrypted;
            if (out == null) return;
            runBusy("Saving…", () -> { writeAll(uri, out); return null; }, r -> {
                pendingEncrypted = null;
                encResult.setText("Encrypted file saved. Attach it to your chat or e-mail.");
                toast("Encrypted file saved.");
            }, this::fileError);
        } else if (rc == RC_OPEN_DECRYPT) {
            loadDecryptFile(uri);
        } else if (rc == RC_SAVE_DECRYPT) {
            if (pendingSaves.isEmpty()) return;
            final byte[] out = (byte[]) pendingSaves.get(0)[1];
            runBusy("Saving…", () -> { writeAll(uri, out); return null; }, r -> {
                if (!pendingSaves.isEmpty()) pendingSaves.remove(0);
                updateDecSave();
                toast(pendingSaves.isEmpty() ? "Saved (not encrypted)."
                        : "Saved. " + pendingSaves.size() + " file(s) left — tap Save file again.");
            }, this::fileError);
        }
    }

    // =====================================================================
    // I/O helpers
    // =====================================================================
    /** Reads a file, stopping as soon as it passes the limit (the size reported by a chat app may be missing). */
    private byte[] readAll(Uri uri, long max) throws Exception {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) throw new FssCrypto.FssException("The file could not be opened.");
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[65536]; int n; long total = 0;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > max) throw new FssCrypto.FssException(TOO_LARGE);
                bo.write(buf, 0, n);
            }
            return bo.toByteArray();
        }
    }
    private void writeAll(Uri uri, byte[] data) throws Exception {
        try (OutputStream out = getContentResolver().openOutputStream(uri, "wt")) {
            out.write(data); out.flush();
        }
    }
    private String displayName(Uri uri) {
        String name = "file";
        try (android.database.Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (i >= 0 && c.getString(i) != null) name = c.getString(i);
            }
        } catch (Exception ignored) { }
        if ("file".equals(name) && uri.getLastPathSegment() != null) name = uri.getLastPathSegment();
        return FssCrypto.safeFileName(name);
    }
    /** File size from the content provider, or -1 if unknown (then we fall back to the read length). */
    private long fileSize(Uri uri) {
        try (android.database.Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int i = c.getColumnIndex(OpenableColumns.SIZE);
                if (i >= 0 && !c.isNull(i)) return c.getLong(i);
            }
        } catch (Exception ignored) { }
        return -1;
    }
    private String stamp() { return new SimpleDateFormat("yyyy-MM-dd_HH-mm-ss", Locale.US).format(new Date()); }

    private String clipboardText() {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null && cm.hasPrimaryClip() && cm.getPrimaryClip().getItemCount() > 0) {
            CharSequence t = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            return t == null ? "" : t.toString();
        }
        return "";
    }
    // Copied decrypted text leaves the clipboard after 15 seconds (0.5.4). Encrypted text stays, so there is time to paste it.
    private static final long CLIP_CLEAR_MS = 15_000L;
    private String clipText;                 // the decrypted text we put in the clipboard, until it is cleared
    private long clipSetAt;
    private boolean clipChangedByOthers;
    private ClipboardManager.OnPrimaryClipChangedListener clipListener;
    private final Runnable clipClear = this::clearClipboardIfOurs;

    private void copyToClipboard(String text, boolean sensitive) {
        if (text == null || text.isEmpty()) { toast("Nothing to copy."); return; }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) return;
        ClipData clip = ClipData.newPlainText("FSS3", text);
        if (sensitive) {                     // Android 13 and later: no preview of the copied text
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
            clip.getDescription().setExtras(extras);
        }
        if (clipListener == null) {
            clipListener = () -> {
                if (clipText != null && System.currentTimeMillis() - clipSetAt > 1000) clipChangedByOthers = true;
            };
            cm.addPrimaryClipChangedListener(clipListener);
        }
        main.removeCallbacks(clipClear);
        clipText = null;
        cm.setPrimaryClip(clip);
        if (sensitive) {
            clipText = text;
            clipSetAt = System.currentTimeMillis();
            clipChangedByOthers = false;
            main.postDelayed(clipClear, CLIP_CLEAR_MS);
            toast("Copied. It will be removed from the clipboard in 15 seconds.");
        } else {
            toast("Copied.");
        }
    }

    /** Clears the clipboard only if it still holds the decrypted text we put there. */
    private void clearClipboardIfOurs() {
        main.removeCallbacks(clipClear);
        if (clipText == null) return;
        String ours = clipText;
        clipText = null;
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm == null) return;
            ClipData cur = null;
            try { cur = cm.getPrimaryClip(); } catch (Exception ignored) { }
            boolean stillOurs;
            if (cur != null && cur.getItemCount() > 0) {
                CharSequence t = cur.getItemAt(0).getText();
                stillOurs = t != null && ours.contentEquals(t);
            } else {
                // Android 10 and later: an app in the background cannot read the clipboard. Rely on the listener.
                stillOurs = cur == null && !clipChangedByOthers;
            }
            if (!stillOurs) return;
            if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
            else cm.setPrimaryClip(ClipData.newPlainText("", ""));
        } catch (Exception ignored) { /* best effort */ }
    }

    @Override protected void onDestroy() {
        clearClipboardIfOurs();
        super.onDestroy();
    }

    private void shareText(String text) {
        if (text == null || text.isEmpty()) { toast("Nothing to share."); return; }
        Intent i = new Intent(Intent.ACTION_SEND);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(i, "Share"));
    }
    private static String humanSize(long n) {
        if (n < 1024) return n + " B";
        if (n < 1024 * 1024) return String.format(Locale.US, "%.1f KB", n / 1024.0);
        if (n < 1024L * 1024 * 1024) return String.format(Locale.US, "%.1f MB", n / (1024.0 * 1024));
        return String.format(Locale.US, "%.2f GB", n / (1024.0 * 1024 * 1024));
    }

    // =====================================================================
    // View helpers (FSS2 palette and style)
    // =====================================================================
    private void header(String a, String b) {
        content.addView(tv(a, 24, true, navy()));
        TextView t = tv(b, 14, false, muted());
        t.setPadding(0, dp(2), 0, dp(10));
        content.addView(t);
    }
    private LinearLayout card() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setBackground(round(Color.WHITE, 16, Color.rgb(226, 232, 240)));
        l.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(6), 0, dp(8));
        l.setLayoutParams(lp);
        return l;
    }
    private TextView label(String s) {
        TextView t = tv(s, 13, true, muted());
        t.setPadding(0, dp(2), 0, dp(4));
        return t;
    }
    private TextView note(String s) {
        TextView t = tv(s, 12, false, muted());
        t.setPadding(0, dp(2), 0, dp(6));
        return t;
    }
    private TextView warning(String s) {
        TextView t = tv("⚠ " + s, 13, true, Color.rgb(126, 75, 20));
        t.setBackground(round(Color.rgb(255, 241, 210), 12, 0));
        t.setPadding(dp(12), dp(8), dp(12), dp(8));
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(8), 0, dp(4));
        t.setLayoutParams(lp);
        return t;
    }
    private TextView tv(String s, int sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        t.setTextColor(color);
        t.setTypeface(Typeface.create("sans-serif", bold ? Typeface.BOLD : Typeface.NORMAL));
        t.setLineSpacing(0f, 1.1f);
        return t;
    }
    private void styleField(EditText e) {
        e.setTextColor(ink());
        e.setHintTextColor(faint());
        e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);   // asks the keyboard not to learn (0.5.4)
        e.setBackground(round(Color.WHITE, 12, border()));
        e.setPadding(dp(12), dp(10), dp(12), dp(10));
        e.setSingleLine(true);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    }
    private void multiline(EditText e) {
        e.setSingleLine(false);
        e.setMinLines(4);
        e.setMaxLines(12);
        e.setGravity(Gravity.TOP | Gravity.START);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
    }
    private Button button(String s, boolean primary) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        b.setMinHeight(dp(48));
        b.setMinimumHeight(dp(48));
        b.setTextColor(primary ? Color.WHITE : navy());
        b.setBackground(round(primary ? accent() : Color.WHITE, 14, primary ? 0 : border()));
        b.setPadding(dp(10), dp(8), dp(10), dp(8));
        b.setStateListAnimator(null);
        return b;
    }
    private Button smallButton(String s) {
        Button b = button(s, false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setMinHeight(dp(38));
        b.setMinimumHeight(dp(38));
        b.setPadding(dp(12), dp(6), dp(12), dp(6));
        return b;
    }
    /** Header title. Name and version stay side by side when they fit. Otherwise the name gets
     *  a little smaller (not below 17sp) and, if that is still not enough, the version moves to
     *  its own line under the name. The About / Lock buttons keep their size. */
    private void fitTitle(final LinearLayout row, final TextView name, final TextView ver) {
        row.getViewTreeObserver().addOnPreDrawListener(new android.view.ViewTreeObserver.OnPreDrawListener() {
            @Override public boolean onPreDraw() {
                if (!row.getViewTreeObserver().isAlive()) return true;
                View parent = (View) row.getParent();
                int avail = parent == null ? 0 : parent.getWidth() - parent.getPaddingLeft() - parent.getPaddingRight();
                if (avail <= 0) return true;                 // not measured yet
                row.getViewTreeObserver().removeOnPreDrawListener(this);
                boolean changed = false;
                float min = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 17, getResources().getDisplayMetrics());
                while (textWidth(name) + textWidth(ver) > avail && name.getTextSize() > min) {
                    name.setTextSize(TypedValue.COMPLEX_UNIT_PX, name.getTextSize() - 1f);
                    changed = true;
                }
                if (textWidth(name) + textWidth(ver) > avail) {
                    row.setOrientation(LinearLayout.VERTICAL);
                    ver.setText("v" + VERSION);
                    float min2 = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 14, getResources().getDisplayMetrics());
                    while (textWidth(name) > avail && name.getTextSize() > min2) {
                        name.setTextSize(TypedValue.COMPLEX_UNIT_PX, name.getTextSize() - 1f);
                    }
                    changed = true;
                }
                return !changed;                             // draw again with the new layout
            }
        });
    }

    private static float textWidth(TextView t) {
        return t.getPaint().measureText(t.getText().toString()) + t.getPaddingLeft() + t.getPaddingRight() + 2f;
    }

    /** About / Lock in the header: one line, only as wide as their text. */
    private Button headerButton(String s) {
        Button b = smallButton(s);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setSingleLine(true);
        return b;
    }

    private LinearLayout equalRow() {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setPadding(0, dp(6), 0, dp(2));
        return r;
    }
    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        return lp;
    }
    private LinearLayout.LayoutParams lpMatch() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(5), 0, dp(5));
        return lp;
    }
    private LinearLayout.LayoutParams lpMatchTop(int topDp) {
        LinearLayout.LayoutParams lp = lpMatch();
        lp.setMargins(0, dp(topDp), 0, dp(2));
        return lp;
    }
    private GradientDrawable round(int fill, int radius, int stroke) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radius));
        if (stroke != 0) g.setStroke(dp(1), stroke);
        return g;
    }
    private void detach(View v) {
        if (v.getParent() instanceof ViewGroup) ((ViewGroup) v.getParent()).removeView(v);
    }
    private int dp(int x) {
        return Math.round(x * getResources().getDisplayMetrics().density);
    }
    private void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }

    // palette (FSS desktop blue / slate)
    private static int accent() { return Color.rgb(29, 78, 216); }    // #1D4ED8
    private static int border() { return Color.rgb(203, 213, 225); }  // #CBD5E1
    private static int navy()   { return Color.rgb(15, 23, 42); }     // #0F172A
    private static int ink()    { return Color.rgb(30, 41, 59); }     // #1E293B
    private static int muted()  { return Color.rgb(100, 116, 139); }  // #64748B
    private static int faint()  { return Color.rgb(176, 190, 206); }  // #B0BECE — subtle hints
    private static int paper()  { return Color.rgb(248, 250, 252); }  // #F8FAFC
}
