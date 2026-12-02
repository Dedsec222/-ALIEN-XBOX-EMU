package com.dedsec.alienmobile;

import android.app.Activity;
import android.os.Bundle;
import android.os.Environment;
import android.content.Intent;
import android.provider.Settings;
import android.net.Uri;
import android.graphics.Color;
import android.widget.*;
import java.io.*;
import java.util.Map;

public class MainActivity extends Activity {
    private volatile Process process;
    private volatile boolean running;
    private TextView output;
    private EditText game;
    private Button launch;

    private void log(String line) {
        runOnUiThread(() -> {
            output.append(line + "\n");
            if (output.length() > 100000)
                output.setText(output.getText()
                    .subSequence(output.length()-80000,
                                 output.length()));
        });
    }

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(1);
        layout.setPadding(24,24,24,24);
        layout.setBackgroundColor(0xff101820);

        TextView title = new TextView(this);
        title.setText("ALIEN MOBILE V58");
        title.setTextColor(0xff00ffcc);
        title.setTextSize(26);
        layout.addView(title);

        game = new EditText(this);
        game.setSingleLine(true);
        game.setTextColor(Color.WHITE);
        game.setText("/sdcard/Download/GTA6.xbox.v1/game_scarlett_master.exe");
        layout.addView(game);

        Button access = new Button(this);
        access.setText("GRANT GAME STORAGE ACCESS");
        access.setOnClickListener(v -> {
            if (android.os.Build.VERSION.SDK_INT >= 30)
                startActivity(new Intent(
                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:" + getPackageName())));
        });
        layout.addView(access);

        launch = new Button(this);
        launch.setText("START ARM64 FEX");
        launch.setOnClickListener(v -> startRuntime());
        layout.addView(launch);

        Button stop = new Button(this);
        stop.setText("STOP ENGINE");
        stop.setOnClickListener(v -> {
            Process p = process;
            if (p != null) p.destroyForcibly();
        });
        layout.addView(stop);

        output = new TextView(this);
        output.setTextColor(0xff00ffcc);
        output.setTextIsSelectable(true);
        output.setTextSize(11);

        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        layout.addView(scroll,
            new LinearLayout.LayoutParams(-1,0,1));

        setContentView(layout);
        log("ARM64 runtime launcher ready.");
        log("Gameplay and Android surface pending.");
    }

    private synchronized void startRuntime() {
        if (running) return;

        File executable = new File(
            game.getText().toString().trim());

        if (!executable.isFile() || !executable.canRead()) {
            log("ERROR: Game executable inaccessible.");
            return;
        }

        running = true;
        launch.setEnabled(false);

        new Thread(() -> {
            try {
                String libs = getApplicationInfo().nativeLibraryDir;
                File home = getFilesDir();
                File shaders = new File(home,"shaders");
                shaders.mkdirs();

                ProcessBuilder pb = new ProcessBuilder(
                    libs + "/libalien_fex_exec.so",
                    executable.getAbsolutePath());

                pb.directory(executable.getParentFile());
                pb.redirectErrorStream(true);

                Map<String,String> e = pb.environment();

                e.put("HOME",home.getAbsolutePath());
                e.put("TMPDIR",getCacheDir().getAbsolutePath());
                e.put("LD_LIBRARY_PATH",libs);
                e.put("ALIEN_GPU_DRIVER","qualcomm");
                e.put("ALIEN_XBOX_MEMORY_EXPERIMENT","1");
                e.put("ALIEN_DEFERRED_BVH","1");
                e.put("ALIEN_XBOX_ROOT_FLAGS_EXPERIMENT","1");
                e.put("ALIEN_ROOT_LAYOUT_EXPERIMENT","1");
                e.put("ALIEN_GROUPED_ROOT_LAYOUT","1");
                e.put("ALIEN_BVH_PIPELINE_PROBE","1");
                e.put("ALIEN_BVH_PSO_EXPERIMENT","1");
                e.put("ALIEN_XBOX_BDA_COMPILE_ONLY","1");
                e.put("ALIEN_SSBO_ALIGNED_BASE_PROBE","1");
                e.put("ALIEN_SHADER_CAPTURE_DIR",
                      shaders.getAbsolutePath());
                e.put("ALIEN_DXIL_COMPILER",
                      libs + "/libalien_dxil_exec.so");

                process = pb.start();

                try (
                    BufferedReader reader = new BufferedReader(
                        new InputStreamReader(process.getInputStream()));
                    PrintWriter writer = new PrintWriter(
                        new File(home,"runtime.log"))
                ) {
                    String line;
                    while ((line=reader.readLine()) != null) {
                        writer.println(line);
                        writer.flush();
                        log(line);
                    }
                }

                log("Engine exit code: " + process.waitFor());

            } catch (Exception ex) {
                log("RUNTIME ERROR: " + ex);
            } finally {
                process = null;
                running = false;
                runOnUiThread(() -> launch.setEnabled(true));
            }
        }).start();
    }

    @Override
    protected void onDestroy() {
        if (process != null) process.destroyForcibly();
        super.onDestroy();
    }
}
