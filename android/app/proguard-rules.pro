-keepattributes Signature,InnerClasses,EnclosingMethod
-keep class com.mass_solutions.mass.state.** { *; }
-keep class com.mass_solutions.mass.network.** { *; }
-keep class com.mass_solutions.mass.security.** { *; }
-keepclassmembers class * {
    @com.google.gson.annotations.SerializedName <fields>;
}
-dontwarn javax.annotation.**
-dontwarn org.codehaus.mojo.animal_sniffer.IgnoreJRERequirement
