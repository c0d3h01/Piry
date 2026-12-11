# UniFFI uses JNA, which needs reflection on these classes.
-keep class com.sun.jna.** { *; }
-keep class uniffi.** { *; }
-dontwarn java.awt.**
