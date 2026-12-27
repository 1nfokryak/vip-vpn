# Keep libbox & Go runtime bindings intact for JNI reflection calls
-keep class io.nekohasekai.libbox.** { *; }
-keep interface io.nekohasekai.libbox.** { *; }
-keep class go.** { *; }
-keep interface go.** { *; }
-dontwarn io.nekohasekai.libbox.**
-dontwarn go.**

# Keep Kotlin callbacks invoked from libbox via Go/JNI
-keep class com.mistmanager.vipvpn.engine.AndroidPlatformInterface** { *; }
-keep class com.mistmanager.vipvpn.engine.AndroidPlatformInterface$* { *; }
-keep class com.mistmanager.vipvpn.engine.VipCommandServerHandler { *; }
-keep class com.mistmanager.vipvpn.engine.ListStringIterator { *; }

# Keep VIP VPN core models & serialization metadata
-keep class com.mistmanager.vipvpn.core.** { *; }
-keepclassmembers class com.mistmanager.vipvpn.core.** {
    *** Companion;
}

# Keep kotlinx.serialization runtime & generated serializers
-keepattributes *Annotation*, InnerClasses
-keepattributes Signature, EnclosingMethod
-keep,includedescriptorclasses class com.mistmanager.vipvpn.**$$serializer { *; }
-keepclassmembers class com.mistmanager.vipvpn.** {
    *** Companion;
}
-keepclasseswithmembers class com.mistmanager.vipvpn.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep Android service entry points
-keep public class com.mistmanager.vipvpn.VipVpnApp { *; }
-keep public class com.mistmanager.vipvpn.MainActivity { *; }
-keep public class com.mistmanager.vipvpn.engine.VipVpnService { *; }
-keep public class com.mistmanager.vipvpn.engine.VipQuickTileService { *; }

# Keep CameraX classes instantiated via reflection and suppress optional ZXing warnings
-keep class androidx.camera.** { *; }
-dontwarn androidx.camera.**
-dontwarn com.google.zxing.**
