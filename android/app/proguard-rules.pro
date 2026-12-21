# R8 rules for the release build.
#
# The app's own code and the libraries are used directly (no reflection, no JCA providers - BouncyCastle is
# used through its lightweight "Bc" classes), so R8 can follow every call. Classes named in the manifest
# (activities, the autofill service) are kept automatically.

# Keep line numbers so crash reports stay readable; the file names themselves are hidden.
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile
