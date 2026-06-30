package com.example.protect;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import dalvik.system.InMemoryDexClassLoader;

/**
 * 壳 Application —— 替代原始 Application 作为入口，负责：
 */
public class StubApplication extends Application {

    /** meta-data 中保存原始 Application 类名的 key
    private static final String META_KEY = "APPLICATION_CLASS_NAME";

    /** 原始 Application 实例（反射创建） */
    private Application mRealApp;

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);

        try {
            // 解密并加载所有加密 DEX（内存中，不落地）
            loadEncryptedDex();

            // 替换 ClassLoader，使系统能加载原始 DEX 中的类
            patchClassLoader(base);
        } catch (Exception e) {
            // 加载失败也继续，至少壳能跑，避免直接崩
            e.printStackTrace();
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();

        try {
            // 通过 meta-data 获取原始 Application 类名
            String realAppName = getOriginalAppName();
            if (realAppName == null || realAppName.isEmpty()) {
                return;
            }

            // 反射实例化原始 Application
            Class<?> realAppClass = Class.forName(realAppName);
            mRealApp = (Application) realAppClass.newInstance();

            // 调用原始 Application 的 attachBaseContext / onCreate
            Method attachMethod = Application.class.getDeclaredMethod(
                    "attach", Context.class);
            attachMethod.setAccessible(true);
            attachMethod.invoke(mRealApp, getBaseContext());

            mRealApp.onCreate();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    @Override
    public void onTerminate() {
        if (mRealApp != null) {
            mRealApp.onTerminate();
        }
        super.onTerminate();
    }

    @Override
    public void onLowMemory() {
        if (mRealApp != null) {
            mRealApp.onLowMemory();
        }
        super.onLowMemory();
    }

    @Override
    public void onTrimMemory(int level) {
        if (mRealApp != null) {
            mRealApp.onTrimMemory(level);
        }
        super.onTrimMemory(level);
    }

    /**
     * 从 assets 中读取所有加密 DEX，AES 解密后在内存中通过
     * {@link InMemoryDexClassLoader} 加载。
     */
    private void loadEncryptedDex() throws Exception {
        List<ByteBuffer> dexBuffers = new ArrayList<>();
        int index = 1;

        while (true) {
            String assetName;
            if (index == 1) {
                assetName = "classes.dex";
            } else {
                assetName = "classes" + index + ".dex";
            }

            byte[] plainDex = readAndDecryptAsset(assetName);
            if (plainDex == null) {
                break; // 没有更多加密 DEX 了
            }
            dexBuffers.add(ByteBuffer.wrap(plainDex));
            index++;
        }

        if (dexBuffers.isEmpty()) {
            throw new IOException("no encrypted dex found in assets");
        }

        // 创建内存 ClassLoader（不落地）
        String libPath = getApplicationInfo().nativeLibraryDir;
        ByteBuffer[] buffers = dexBuffers.toArray(new ByteBuffer[0]);

        InMemoryDexClassLoader dexLoader;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            // API 27+: 多 DEX + library 路径
            dexLoader = new InMemoryDexClassLoader(
                    buffers, libPath, getClassLoader());
        } else {
            // API 26: 单 DEX，无 library 路径
            dexLoader = new InMemoryDexClassLoader(
                    buffers[0], getClassLoader());
        }

        // 保存到成员变量（patchClassLoader 时会用到）
        sPendingClassLoader = dexLoader;
    }

    /**
     * 读取 assets 文件并解密。
     *
     * @return 解密后的明文，若文件不存在则返回 null
     */
    private byte[] readAndDecryptAsset(String assetName) {
        InputStream in = null;
        try {
            in = getAssets().open(assetName);
            return AesUtils.decrypt(in);
        } catch (IOException e) {
            return null; // 文件不存在
        } catch (Exception e) {
            e.printStackTrace();
            return null;
        } finally {
            if (in != null) {
                try { in.close(); } catch (IOException ignored) {}
            }
        }
    }

    private static ClassLoader sPendingClassLoader;

    /**
     * 替换当前进程的 ClassLoader，使系统能加载原始 DEX 中的类。
     **/
    private void patchClassLoader(Context base) throws Exception {
        if (sPendingClassLoader == null) {
            return;
        }

        // 获取 ContextImpl -> LoadedApk
        Context contextImpl = base;
        
        // base 的实际类型是 ContextImpl
        Field loadedApkField = contextImpl.getClass().getDeclaredField("mPackageInfo");
        loadedApkField.setAccessible(true);
        Object loadedApk = loadedApkField.get(contextImpl);

        // 获取当前 ClassLoader
        Field clField = loadedApk.getClass().getDeclaredField("mClassLoader");
        clField.setAccessible(true);

        // 替换为新的 ClassLoader
        clField.set(loadedApk, sPendingClassLoader);

        sPendingClassLoader = null;
    }

    /**
     * 从 AndroidManifest.xml 的 meta-data 中读取原始 Application 类名。
     */
    private String getOriginalAppName() {
        try {
            ApplicationInfo ai = getPackageManager().getApplicationInfo(
                    getPackageName(),
                    PackageManager.GET_META_DATA
            );
            if (ai.metaData != null && ai.metaData.containsKey(META_KEY)) {
                return ai.metaData.getString(META_KEY);
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }
}
