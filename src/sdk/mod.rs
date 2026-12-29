//! Lazy Java `.class` / `android.jar` SDK indexer for zero-config Android API interop (API 31..37).

use crate::dex::reader::{DexIndex, ParsedDexClass};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use zip::ZipArchive;

const ACC_PUBLIC: u16 = 0x0001;
const ACC_PRIVATE: u16 = 0x0002;
const ACC_STATIC: u16 = 0x0008;
const ACC_INTERFACE: u16 = 0x0200;

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct JvmMethodSig {
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub is_static: bool,
    pub is_private: bool,
    pub is_public: bool,
}

#[derive(Clone, Debug)]
pub struct JvmFieldSig {
    pub name: String,
    pub descriptor: String,
    pub is_static: bool,
    pub is_private: bool,
}

#[derive(Clone, Debug)]
pub struct JvmClassInfo {
    pub internal_name: String,
    pub descriptor: String,
    pub super_internal_name: Option<String>,
    pub interfaces: Vec<String>,
    pub is_interface: bool,
    pub methods: Vec<JvmMethodSig>,
    pub fields: Vec<JvmFieldSig>,
}

/// Parses JVM method descriptor like `"(Ljava/lang/String;I)V"` into `(params, return_type)`.
pub fn parse_method_descriptor(desc: &str) -> Option<(Vec<String>, String)> {
    let bytes = desc.as_bytes();
    if *bytes.first()? != b'(' {
        return None;
    }
    let mut i = 1;
    let mut params = Vec::new();
    while i < bytes.len() && bytes[i] != b')' {
        let (ty, next) = parse_type_descriptor(desc, i)?;
        params.push(ty);
        i = next;
    }
    if i >= bytes.len() || bytes[i] != b')' {
        return None;
    }
    let (ret, _) = parse_type_descriptor(desc, i + 1)?;
    Some((params, ret))
}

fn parse_type_descriptor(desc: &str, mut i: usize) -> Option<(String, usize)> {
    let start = i;
    let bytes = desc.as_bytes();
    while i < bytes.len() && bytes[i] == b'[' {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    match bytes[i] {
        b'V' | b'Z' | b'B' | b'C' | b'S' | b'I' | b'J' | b'F' | b'D' => {
            Some((desc[start..=i].to_string(), i + 1))
        }
        b'L' => {
            let semi = desc[i..].find(';')?;
            let end = i + semi + 1;
            Some((desc[start..end].to_string(), end))
        }
        _ => None,
    }
}

/// Converts `"android.util.Log"` or `"Landroid/util/Log;"` -> `"android/util/Log"`.
pub fn to_internal_name(name: &str) -> String {
    let trimmed = name
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(name);
    trimmed.replace('.', "/")
}

enum StubSource {
    Jar(ZipArchive<File>),
    Dex(DexIndex),
    Apk(Vec<DexIndex>),
    Sstub(HashMap<String, JvmClassInfo>),
}

impl StubSource {
    fn from_path(path: &Path) -> Result<Self, String> {
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "sstub" => {
                let text = fs::read_to_string(path)
                    .map_err(|e| format!("Failed to read sstub {}: {}", path.display(), e))?;
                Ok(StubSource::Sstub(parse_sstub(&text)?))
            }
            "dex" => {
                let data = fs::read(path)
                    .map_err(|e| format!("Failed to read dex {}: {}", path.display(), e))?;
                Ok(StubSource::Dex(DexIndex::from_bytes(data)?))
            }
            "apk" => {
                let file = File::open(path)
                    .map_err(|e| format!("Failed to open APK {}: {}", path.display(), e))?;
                let mut archive = ZipArchive::new(file)
                    .map_err(|e| format!("Failed to read APK zip {}: {}", path.display(), e))?;
                let mut dex_names = Vec::new();
                for i in 0..archive.len() {
                    if let Ok(entry) = archive.by_index(i) {
                        let name = entry.name().map(|s| s.to_string()).unwrap_or_default();
                        if name.starts_with("classes") && name.ends_with(".dex") {
                            dex_names.push(name);
                        }
                    }
                }
                dex_names.sort_by_key(|name| {
                    let num_str = name
                        .strip_prefix("classes")
                        .and_then(|s| s.strip_suffix(".dex"))
                        .unwrap_or("");
                    if num_str.is_empty() {
                        1usize
                    } else {
                        num_str.parse::<usize>().unwrap_or(usize::MAX)
                    }
                });
                let mut dexes = Vec::with_capacity(dex_names.len());
                for dex_name in dex_names {
                    let mut entry = archive
                        .by_name(&dex_name)
                        .map_err(|e| format!("Failed to open {} in APK: {}", dex_name, e))?;
                    let mut buf = Vec::with_capacity(entry.size() as usize);
                    entry
                        .read_to_end(&mut buf)
                        .map_err(|e| format!("Failed to read {} in APK: {}", dex_name, e))?;
                    dexes.push(DexIndex::from_bytes(buf)?);
                }
                if dexes.is_empty() {
                    return Err(format!("No classes*.dex entries found in APK {}", path.display()));
                }
                Ok(StubSource::Apk(dexes))
            }
            _ => {
                let file = File::open(path)
                    .map_err(|e| format!("Failed to open SDK jar {}: {}", path.display(), e))?;
                let archive = ZipArchive::new(file)
                    .map_err(|e| format!("Failed to read SDK jar {}: {}", path.display(), e))?;
                Ok(StubSource::Jar(archive))
            }
        }
    }

    fn get_class(&mut self, internal: &str) -> Option<JvmClassInfo> {
        match self {
            StubSource::Sstub(map) => map.get(internal).cloned(),
            StubSource::Dex(dex) => dex.get_class(internal).map(dex_class_to_jvm),
            StubSource::Apk(dexes) => {
                for dex in dexes {
                    if let Some(cls) = dex.get_class(internal) {
                        return Some(dex_class_to_jvm(cls));
                    }
                }
                None
            }
            StubSource::Jar(archive) => {
                let entry_name = format!("{}.class", internal);
                let mut entry = archive.by_name(&entry_name).ok()?;
                let mut bytes = Vec::with_capacity(entry.size() as usize);
                entry.read_to_end(&mut bytes).ok()?;
                parse_classfile(&bytes).ok()
            }
        }
    }

    fn has_package_prefix(&mut self, prefix_slash: &str) -> bool {
        match self {
            StubSource::Sstub(map) => map.keys().any(|k| k.starts_with(prefix_slash)),
            StubSource::Dex(dex) => dex.class_names().any(|k| k.starts_with(prefix_slash)),
            StubSource::Apk(dexes) => dexes
                .iter()
                .any(|d| d.class_names().any(|k| k.starts_with(prefix_slash))),
            StubSource::Jar(archive) => archive
                .file_names()
                .any(|n| n.map_or(false, |name| name.starts_with(prefix_slash))),
        }
    }
}

pub struct SdkIndex {
    sources: Vec<StubSource>,
    cache: HashMap<String, Option<JvmClassInfo>>,
}

const BUILTIN_CORE_MSTUB: &str = r#"
# Built-in Core Java & Android Graphics Stubs
C java/lang/Object
  M + <init> ()V
  M + equals (Ljava/lang/Object;)Z
  M + getClass ()Ljava/lang/Class;
  M + hashCode ()I
  M + toString ()Ljava/lang/String;
C java/lang/Class : java/lang/Object
  M + getName ()Ljava/lang/String;
  M + getSimpleName ()Ljava/lang/String;
  M + getSuperclass ()Ljava/lang/Class;
  M + getClassLoader ()Ljava/lang/ClassLoader;
C java/lang/String : java/lang/Object
  M + length ()I
  M + equals (Ljava/lang/Object;)Z
  M + contains (Ljava/lang/CharSequence;)Z
  M + startsWith (Ljava/lang/String;)Z
  M + endsWith (Ljava/lang/String;)Z
  M + toLowerCase ()Ljava/lang/String;
  M + toUpperCase ()Ljava/lang/String;
  M + trim ()Ljava/lang/String;
  M + isEmpty ()Z
  M + substring (I)Ljava/lang/String;
  M + substring (II)Ljava/lang/String;
  M + indexOf (Ljava/lang/String;)I
  M + lastIndexOf (Ljava/lang/String;)I
  M + replace (Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;
  M + charAt (I)C
C java/io/File : java/lang/Object
  M + <init> (Ljava/lang/String;)V
  M + <init> (Ljava/io/File;Ljava/lang/String;)V
  M + <init> (Ljava/lang/String;Ljava/lang/String;)V
  M + exists ()Z
  M + isFile ()Z
  M + isDirectory ()Z
  M + getName ()Ljava/lang/String;
  M + getPath ()Ljava/lang/String;
  M + getAbsolutePath ()Ljava/lang/String;
  M + length ()J
  M + delete ()Z
  M + mkdirs ()Z
C java/io/InputStream : java/lang/Object
  M + read ()I
  M + read ([B)I
  M + read ([BII)I
  M + close ()V
C java/io/FileInputStream : java/io/InputStream
  M + <init> (Ljava/io/File;)V
  M + <init> (Ljava/lang/String;)V
  M + read ()I
  M + read ([B)I
  M + read ([BII)I
  M + close ()V
C java/util/ArrayList : java/lang/Object
  M + <init> ()V
  M + <init> (I)V
  M + add (Ljava/lang/Object;)Z
  M + get (I)Ljava/lang/Object;
  M + size ()I
  M + isEmpty ()Z
  M + clear ()V
C java/util/List : java/lang/Object
  M + add (Ljava/lang/Object;)Z
  M + get (I)Ljava/lang/Object;
  M + size ()I
  M + isEmpty ()Z
  M + clear ()V
C java/lang/System : java/lang/Object
  M S+ nanoTime ()J
  M S+ currentTimeMillis ()J
  M S+ identityHashCode (Ljava/lang/Object;)I
C java/lang/Math : java/lang/Object
  M S+ abs (I)I
  M S+ abs (F)F
  M S+ min (II)I
  M S+ min (FF)F
  M S+ max (II)I
  M S+ max (FF)F
  M S+ round (F)I
C android/util/Log : java/lang/Object
  M S+ d (Ljava/lang/String;Ljava/lang/String;)I
  M S+ i (Ljava/lang/String;Ljava/lang/String;)I
  M S+ w (Ljava/lang/String;Ljava/lang/String;)I
  M S+ e (Ljava/lang/String;Ljava/lang/String;)I
  M S+ e (Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I
C android/util/DisplayMetrics : java/lang/Object
  F + density F
  F + scaledDensity F
  F + densityDpi I
  F + widthPixels I
  F + heightPixels I
C android/content/res/Resources : java/lang/Object
  M S+ getSystem ()Landroid/content/res/Resources;
  M + getDisplayMetrics ()Landroid/util/DisplayMetrics;
C android/graphics/Rect : java/lang/Object
  F + left I
  F + top I
  F + right I
  F + bottom I
  M + <init> ()V
  M + <init> (IIII)V
  M + width ()I
  M + height ()I
  M + centerX ()I
  M + centerY ()I
  M + isEmpty ()Z
  M + set (IIII)V
C android/graphics/RectF : java/lang/Object
  F + left F
  F + top F
  F + right F
  F + bottom F
  M + <init> ()V
  M + <init> (FFFF)V
  M + <init> (Landroid/graphics/Rect;)V
  M + width ()F
  M + height ()F
  M + centerX ()F
  M + centerY ()F
  M + isEmpty ()Z
  M + set (FFFF)V
  M + set (Landroid/graphics/Rect;)V
  M + inset (FF)V
  M + offset (FF)V
C android/graphics/Point : java/lang/Object
  F + x I
  F + y I
  M + <init> ()V
  M + <init> (II)V
  M + <init> (Landroid/graphics/Point;)V
  M + set (II)V
  M + equals (II)Z
C android/graphics/PointF : java/lang/Object
  F + x F
  F + y F
  M + <init> ()V
  M + <init> (FF)V
  M + <init> (Landroid/graphics/Point;)V
  M + <init> (Landroid/graphics/PointF;)V
  M + set (FF)V
C android/graphics/Matrix : java/lang/Object
  F S+ MSCALE_X I
  F S+ MSKEW_X I
  F S+ MTRANS_X I
  F S+ MSKEW_Y I
  F S+ MSCALE_Y I
  F S+ MTRANS_Y I
  F S+ MPERSP_0 I
  F S+ MPERSP_1 I
  F S+ MPERSP_2 I
  M + <init> ()V
  M + <init> (Landroid/graphics/Matrix;)V
  M + reset ()V
  M + set (Landroid/graphics/Matrix;)V
  M + getValues ([F)V
  M + setValues ([F)V
  M + isIdentity ()Z
  M + preConcat (Landroid/graphics/Matrix;)Z
  M + postConcat (Landroid/graphics/Matrix;)Z
  M + invert (Landroid/graphics/Matrix;)Z
  M + setTranslate (FF)V
  M + setScale (FF)V
  M + setScale (FFFF)V
  M + setRotate (F)V
  M + setRotate (FFF)V
  M + postTranslate (FF)Z
  M + postScale (FF)Z
  M + postScale (FFFF)Z
  M + postRotate (F)Z
  M + postRotate (FFF)Z
  M + preTranslate (FF)Z
  M + preScale (FF)Z
C android/graphics/Shader : java/lang/Object
  M + setLocalMatrix (Landroid/graphics/Matrix;)V
C android/graphics/Shader$TileMode : java/lang/Enum
  F S+ CLAMP Landroid/graphics/Shader$TileMode;
  F S+ MIRROR Landroid/graphics/Shader$TileMode;
  F S+ REPEAT Landroid/graphics/Shader$TileMode;
C android/graphics/Bitmap : java/lang/Object
  M S+ createBitmap (IILandroid/graphics/Bitmap$Config;)Landroid/graphics/Bitmap;
  M S+ createScaledBitmap (Landroid/graphics/Bitmap;IIZ)Landroid/graphics/Bitmap;
  M + getWidth ()I
  M + getHeight ()I
  M + getPixel (II)I
  M + isRecycled ()Z
  M + recycle ()V
C android/graphics/Bitmap$Config : java/lang/Enum
  F S+ ARGB_8888 Landroid/graphics/Bitmap$Config;
  F S+ RGB_565 Landroid/graphics/Bitmap$Config;
C android/graphics/BitmapShader : android/graphics/Shader
  M + <init> (Landroid/graphics/Bitmap;Landroid/graphics/Shader$TileMode;Landroid/graphics/Shader$TileMode;)V
C android/graphics/LinearGradient : android/graphics/Shader
  M + <init> (FFFFIILandroid/graphics/Shader$TileMode;)V
  M + <init> (FFFF[I[FLandroid/graphics/Shader$TileMode;)V
C android/graphics/ColorFilter : java/lang/Object
C android/graphics/PorterDuff$Mode : java/lang/Enum
  F S+ CLEAR Landroid/graphics/PorterDuff$Mode;
  F S+ SRC Landroid/graphics/PorterDuff$Mode;
  F S+ DST Landroid/graphics/PorterDuff$Mode;
  F S+ SRC_OVER Landroid/graphics/PorterDuff$Mode;
  F S+ DST_OVER Landroid/graphics/PorterDuff$Mode;
  F S+ SRC_IN Landroid/graphics/PorterDuff$Mode;
  F S+ DST_IN Landroid/graphics/PorterDuff$Mode;
  F S+ SRC_OUT Landroid/graphics/PorterDuff$Mode;
  F S+ DST_OUT Landroid/graphics/PorterDuff$Mode;
  F S+ SRC_ATOP Landroid/graphics/PorterDuff$Mode;
  F S+ DST_ATOP Landroid/graphics/PorterDuff$Mode;
  F S+ XOR Landroid/graphics/PorterDuff$Mode;
  F S+ DARKEN Landroid/graphics/PorterDuff$Mode;
  F S+ LIGHTEN Landroid/graphics/PorterDuff$Mode;
  F S+ MULTIPLY Landroid/graphics/PorterDuff$Mode;
  F S+ SCREEN Landroid/graphics/PorterDuff$Mode;
  F S+ ADD Landroid/graphics/PorterDuff$Mode;
  F S+ OVERLAY Landroid/graphics/PorterDuff$Mode;
C android/graphics/PorterDuffColorFilter : android/graphics/ColorFilter
  M + <init> (ILandroid/graphics/PorterDuff$Mode;)V
C android/graphics/Paint : java/lang/Object
  F S+ ANTI_ALIAS_FLAG I
  F S+ FILTER_BITMAP_FLAG I
  F S+ DITHER_FLAG I
  M + <init> ()V
  M + <init> (I)V
  M + <init> (Landroid/graphics/Paint;)V
  M + reset ()V
  M + set (Landroid/graphics/Paint;)V
  M + getColor ()I
  M + setColor (I)V
  M + getAlpha ()I
  M + setAlpha (I)V
  M + setAntiAlias (Z)V
  M + setFilterBitmap (Z)V
  M + setDither (Z)V
  M + getStrokeWidth ()F
  M + setStrokeWidth (F)V
  M + getStyle ()Landroid/graphics/Paint$Style;
  M + setStyle (Landroid/graphics/Paint$Style;)V
  M + setStrokeCap (Landroid/graphics/Paint$Cap;)V
  M + setStrokeJoin (Landroid/graphics/Paint$Join;)V
  M + getShader ()Landroid/graphics/Shader;
  M + setShader (Landroid/graphics/Shader;)Landroid/graphics/Shader;
  M + getColorFilter ()Landroid/graphics/ColorFilter;
  M + setColorFilter (Landroid/graphics/ColorFilter;)Landroid/graphics/ColorFilter;
  M + setShadowLayer (FFFI)V
  M + clearShadowLayer ()V
  M + setTextSize (F)V
  M + measureText (Ljava/lang/String;)F
C android/graphics/Paint$Style : java/lang/Enum
  F S+ FILL Landroid/graphics/Paint$Style;
  F S+ STROKE Landroid/graphics/Paint$Style;
  F S+ FILL_AND_STROKE Landroid/graphics/Paint$Style;
C android/graphics/Paint$Cap : java/lang/Enum
  F S+ BUTT Landroid/graphics/Paint$Cap;
  F S+ ROUND Landroid/graphics/Paint$Cap;
  F S+ SQUARE Landroid/graphics/Paint$Cap;
C android/graphics/Paint$Join : java/lang/Enum
  F S+ MITER Landroid/graphics/Paint$Join;
  F S+ ROUND Landroid/graphics/Paint$Join;
  F S+ BEVEL Landroid/graphics/Paint$Join;
C android/graphics/Path : java/lang/Object
  M + <init> ()V
  M + reset ()V
  M + rewind ()V
  M + isEmpty ()Z
  M + close ()V
  M + moveTo (FF)V
  M + lineTo (FF)V
  M + quadTo (FFFF)V
  M + cubicTo (FFFFFF)V
  M + addRect (FFFFLandroid/graphics/Path$Direction;)V
  M + addRect (Landroid/graphics/RectF;Landroid/graphics/Path$Direction;)V
  M + addRoundRect (FFFFFFLandroid/graphics/Path$Direction;)V
  M + addRoundRect (Landroid/graphics/RectF;FFLandroid/graphics/Path$Direction;)V
  M + addRoundRect (Landroid/graphics/RectF;[FLandroid/graphics/Path$Direction;)V
  M + addCircle (FFFLandroid/graphics/Path$Direction;)V
  M + offset (FF)V
C android/graphics/Path$Direction : java/lang/Enum
  F S+ CW Landroid/graphics/Path$Direction;
  F S+ CCW Landroid/graphics/Path$Direction;
C android/graphics/Canvas : java/lang/Object
  M + <init> ()V
  M + <init> (Landroid/graphics/Bitmap;)V
  M + getWidth ()I
  M + getHeight ()I
  M + save ()I
  M + saveLayerAlpha (FFFFI)I
  M + saveLayerAlpha (Landroid/graphics/RectF;I)I
  M + restore ()V
  M + restoreToCount (I)V
  M + getMatrix (Landroid/graphics/Matrix;)V
  M + getMatrix ()Landroid/graphics/Matrix;
  M + concat (Landroid/graphics/Matrix;)V
  M + translate (FF)V
  M + scale (FF)V
  M + scale (FFFF)V
  M + rotate (F)V
  M + rotate (FFF)V
  M + clipRect (FFFF)Z
  M + clipRect (IIII)Z
  M + clipRect (Landroid/graphics/Rect;)Z
  M + clipRect (Landroid/graphics/RectF;)Z
  M + clipPath (Landroid/graphics/Path;)Z
  M + drawColor (I)V
  M + drawARGB (IIII)V
  M + drawPaint (Landroid/graphics/Paint;)V
  M + drawLine (FFFFLandroid/graphics/Paint;)V
  M + drawRect (FFFFLandroid/graphics/Paint;)V
  M + drawRect (Landroid/graphics/Rect;Landroid/graphics/Paint;)V
  M + drawRect (Landroid/graphics/RectF;Landroid/graphics/Paint;)V
  M + drawRoundRect (FFFFFFLandroid/graphics/Paint;)V
  M + drawRoundRect (Landroid/graphics/RectF;FFLandroid/graphics/Paint;)V
  M + drawCircle (FFFLandroid/graphics/Paint;)V
  M + drawOval (FFFFLandroid/graphics/Paint;)V
  M + drawOval (Landroid/graphics/RectF;Landroid/graphics/Paint;)V
  M + drawArc (FFFFFFZLandroid/graphics/Paint;)V
  M + drawPath (Landroid/graphics/Path;Landroid/graphics/Paint;)V
  M + drawBitmap (Landroid/graphics/Bitmap;FFLandroid/graphics/Paint;)V
  M + drawBitmap (Landroid/graphics/Bitmap;Landroid/graphics/Rect;Landroid/graphics/Rect;Landroid/graphics/Paint;)V
  M + drawBitmap (Landroid/graphics/Bitmap;Landroid/graphics/Rect;Landroid/graphics/RectF;Landroid/graphics/Paint;)V
  M + drawText (Ljava/lang/String;FFLandroid/graphics/Paint;)V
C android/graphics/drawable/Drawable : java/lang/Object
  M + draw (Landroid/graphics/Canvas;)V
  M + getBounds ()Landroid/graphics/Rect;
  M + setBounds (IIII)V
  M + setAlpha (I)V
  M + setColorFilter (Landroid/graphics/ColorFilter;)V
  M + getIntrinsicWidth ()I
  M + getIntrinsicHeight ()I
C android/graphics/drawable/BitmapDrawable : android/graphics/drawable/Drawable
  M + getBitmap ()Landroid/graphics/Bitmap;
C android/graphics/drawable/ColorDrawable : android/graphics/drawable/Drawable
  M + <init> (I)V
  M + getColor ()I
  M + setColor (I)V
C org/telegram/ui/ActionBar/MessageDrawable : android/graphics/drawable/Drawable
  M + draw (Landroid/graphics/Canvas;)V
  M + draw (Landroid/graphics/Canvas;Landroid/graphics/Paint;)V
  M + getPath ()Landroid/graphics/Path;
  M + getPaint (Z)Landroid/graphics/Paint;
  M + hasGradient ()Z
  M + isOut ()Z
"#;

impl SdkIndex {
    pub fn new_empty() -> Self {
        Self {
            sources: Vec::new(),
            cache: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut idx = Self::new_empty();
        idx.add_stub_path(path)?;
        Ok(idx)
    }

    pub fn add_stub_path(&mut self, path: &Path) -> Result<(), String> {
        let src = StubSource::from_path(path)?;
        self.sources.insert(0, src);
        self.cache.clear();
        Ok(())
    }

    fn push_stub_path(&mut self, path: &Path) -> Result<(), String> {
        let src = StubSource::from_path(path)?;
        self.sources.push(src);
        self.cache.clear();
        Ok(())
    }

    #[allow(dead_code)]
    pub fn load_default() -> Option<Self> {
        Self::load_with_stubs(&[])
    }

    /// Loads explicit `-s/--stub` paths first, then `SYNVRA_STUBS`, then default `android.jar`.
    pub fn load_with_stubs(stub_paths: &[PathBuf]) -> Option<Self> {
        let mut idx = Self::new_empty();
        for p in stub_paths {
            if let Err(e) = idx.push_stub_path(p) {
                eprintln!("[synvra stub warning] {}: {}", p.display(), e);
            }
        }
        if let Ok(env_stubs) = std::env::var("SYNVRA_STUBS") {
            for p in std::env::split_paths(&env_stubs) {
                if !p.as_os_str().is_empty() {
                    if let Err(e) = idx.push_stub_path(&p) {
                        eprintln!("[synvra stub warning] {}: {}", p.display(), e);
                    }
                }
            }
        }
        let mut loaded_base = false;
        if let Ok(custom) = std::env::var("SYNVRA_ANDROID_JAR") {
            if idx.push_stub_path(Path::new(&custom)).is_ok() {
                loaded_base = true;
            }
        }
        if !loaded_base {
            for candidate in ["android.jar", "libs/android.jar"] {
                let p = Path::new(candidate);
                if p.exists() && idx.push_stub_path(p).is_ok() {
                    loaded_base = true;
                    break;
                }
            }
        }
        if !loaded_base {
            if let Ok(exe) = std::env::current_exe() {
                let mut dir = exe.parent();
                for _ in 0..4 {
                    if let Some(d) = dir {
                        let p = d.join("android.jar");
                        if p.exists() && idx.push_stub_path(&p).is_ok() {
                            break;
                        }
                        dir = d.parent();
                    } else {
                        break;
                    }
                }
            }
        }
        static BUILTIN_CACHE: std::sync::OnceLock<HashMap<String, JvmClassInfo>> =
            std::sync::OnceLock::new();
        let builtin_map = BUILTIN_CACHE
            .get_or_init(|| parse_sstub(BUILTIN_CORE_MSTUB).unwrap_or_default())
            .clone();
        if !builtin_map.is_empty() {
            idx.sources.push(StubSource::Sstub(builtin_map));
        }
        if idx.sources.is_empty() {
            None
        } else {
            Some(idx)
        }
    }

    pub fn find_methods_by_name(&mut self, class_name: &str, method_name: &str) -> Vec<JvmMethodSig> {
        let mut out = Vec::new();
        let mut current = Some(to_internal_name(class_name));
        let mut visited = HashSet::new();
        while let Some(cur) = current {
            if !visited.insert(cur.clone()) {
                break;
            }
            let Some(cls) = self.get_class(&cur) else {
                break;
            };
            for m in &cls.methods {
                if m.name == method_name {
                    out.push(m.clone());
                }
            }
            if !out.is_empty() {
                break;
            }
            current = cls.super_internal_name;
        }
        out
    }

    pub fn has_class(&mut self, name: &str) -> bool {
        self.get_class(name).is_some()
    }

    pub fn has_package_prefix(&mut self, internal_pkg: &str) -> bool {
        let prefix = format!("{}/", internal_pkg.trim_end_matches('/'));
        self.sources
            .iter_mut()
            .any(|src| src.has_package_prefix(&prefix))
    }

    fn lookup_sources(&mut self, internal: &str) -> Option<JvmClassInfo> {
        for src in &mut self.sources {
            if let Some(info) = src.get_class(internal) {
                return Some(info);
            }
        }
        None
    }

    pub fn get_class(&mut self, name: &str) -> Option<JvmClassInfo> {
        let internal = to_internal_name(name);
        if let Some(cached) = self.cache.get(&internal) {
            return cached.clone();
        }
        let mut parsed = self.lookup_sources(&internal);
        if parsed.is_none() {
            // Try nested-class '$' resolution when dotted form like `Paint.Style` produced `/`.
            let mut candidate = internal.clone();
            for _ in 0..3 {
                if let Some(slash) = candidate.rfind('/') {
                    candidate.replace_range(slash..slash + 1, "$");
                    if let Some(hit) = self.lookup_sources(&candidate) {
                        parsed = Some(hit);
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.cache.insert(internal, parsed.clone());
        parsed
    }

    /// Returns true if `actual` is equal to or a subclass/subinterface of `expected`.
    pub fn is_subclass(&mut self, actual: &str, expected: &str) -> bool {
        let act_desc = if actual.starts_with('L') && actual.ends_with(';') {
            actual.to_string()
        } else {
            format!("L{};", actual)
        };
        let exp_desc = if expected.starts_with('L') && expected.ends_with(';') {
            expected.to_string()
        } else {
            format!("L{};", expected)
        };
        self.subtype_distance(&act_desc, &exp_desc).is_some()
    }

    /// Returns inheritance distance from `actual_desc` to `expected_desc` (`1` = direct parent/iface).
    pub fn subtype_distance(&mut self, actual_desc: &str, expected_desc: &str) -> Option<usize> {
        let act_internal = actual_desc.strip_prefix('L')?.strip_suffix(';')?;
        let exp_internal = expected_desc.strip_prefix('L')?.strip_suffix(';')?;
        if act_internal == exp_internal {
            return Some(0);
        }
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut visited: HashSet<String> = HashSet::new();
        queue.push_back((act_internal.to_string(), 0));
        visited.insert(act_internal.to_string());

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= 24 {
                continue;
            }
            let Some(cls) = self.get_class(&cur) else {
                continue;
            };
            if let Some(sup) = cls.super_internal_name {
                if sup == exp_internal {
                    return Some(depth + 1);
                }
                if visited.insert(sup.clone()) {
                    queue.push_back((sup, depth + 1));
                }
            }
            for iface in cls.interfaces {
                if iface == exp_internal {
                    return Some(depth + 1);
                }
                if visited.insert(iface.clone()) {
                    queue.push_back((iface, depth + 1));
                }
            }
        }
        None
    }

    fn score_single_param(&mut self, exp: &str, act: &str) -> Option<i32> {
        if exp == act {
            return Some(10);
        }
        if exp.starts_with('[') && act.starts_with('[') {
            let exp_elem = &exp[1..];
            let act_elem = &act[1..];
            if (exp_elem.starts_with('L') || exp_elem.starts_with('['))
                && (act_elem.starts_with('L') || act_elem.starts_with('['))
            {
                return self.score_single_param(exp_elem, act_elem).map(|s| s.min(9));
            }
            return None;
        }
        if let Some(dist) = self.subtype_distance(act, exp) {
            // Exact is 10; direct super/interface gets 8, deeper ancestors 4..=7, above generic Object (3).
            return Some((9usize.saturating_sub(dist.min(5))).max(4) as i32);
        }
        if act == "Ljava/lang/String;" && exp == "Ljava/lang/CharSequence;" {
            return Some(5);
        }
        if act == "I" && exp == "F" {
            return Some(4);
        }
        if (act.starts_with('L') || act.starts_with('[')) && exp == "Ljava/lang/Object;" {
            return Some(3);
        }
        if (act == "Ljava/lang/Integer;" && matches!(exp, "I" | "B" | "S"))
            || (act == "Ljava/lang/Float;" && exp == "F")
            || (act == "Ljava/lang/Boolean;" && exp == "Z")
            || (act == "Ljava/lang/Number;" && matches!(exp, "I" | "F" | "B" | "S"))
        {
            return Some(2);
        }
        if act == "Ljava/lang/Object;"
            && (exp.starts_with('L') || exp.starts_with('[') || matches!(exp, "I" | "F" | "Z" | "B" | "S"))
        {
            return Some(1);
        }
        if matches!(exp, "Ljava/lang/CharSequence;" | "Ljava/lang/Throwable;") && act.starts_with('L') {
            return Some(1);
        }
        None
    }

    fn score_params(&mut self, expected: &[String], actual: &[String]) -> Option<i32> {
        let mut score = 0;
        for (exp, act) in expected.iter().zip(actual.iter()) {
            score += self.score_single_param(exp, act)?;
        }
        Some(score)
    }

    fn pick_best_method(
        &mut self,
        methods: &[JvmMethodSig],
        owner_desc: &str,
        is_iface: bool,
        method_name: &str,
        arg_descs: &[String],
        best: &mut Option<(i32, String, bool, JvmMethodSig)>,
    ) {
        for m in methods {
            if m.name != method_name || m.params.len() != arg_descs.len() {
                continue;
            }
            if let Some(score) = self.score_params(&m.params, arg_descs) {
                let is_better = best.as_ref().map_or(true, |(b, _, _, _)| score > *b);
                if is_better {
                    *best = Some((score, owner_desc.to_string(), is_iface, m.clone()));
                }
            }
        }
    }

    /// Resolves a method overload on `class_name` (walking superclasses & interfaces) matching argument types.
    pub fn resolve_method(
        &mut self,
        class_name: &str,
        method_name: &str,
        arg_descs: &[String],
    ) -> Option<(String, bool, JvmMethodSig)> {
        let max_score = (arg_descs.len() as i32) * 10;
        let mut current = Some(to_internal_name(class_name));
        let mut best: Option<(i32, String, bool, JvmMethodSig)> = None;
        let mut visited = HashSet::new();
        let mut ifaces = VecDeque::new();

        while let Some(cur_name) = current {
            if !visited.insert(cur_name.clone()) {
                break;
            }
            let Some(cls) = self.get_class(&cur_name) else {
                break;
            };
            for iface in &cls.interfaces {
                ifaces.push_back(iface.clone());
            }
            self.pick_best_method(
                &cls.methods,
                &cls.descriptor,
                cls.is_interface,
                method_name,
                arg_descs,
                &mut best,
            );
            if best.as_ref().map_or(false, |(s, _, _, _)| *s == max_score) {
                break;
            }
            current = cls.super_internal_name;
        }

        if best.is_none() {
            while let Some(iface_name) = ifaces.pop_front() {
                if !visited.insert(iface_name.clone()) {
                    continue;
                }
                let Some(cls) = self.get_class(&iface_name) else {
                    continue;
                };
                for sub_iface in &cls.interfaces {
                    ifaces.push_back(sub_iface.clone());
                }
                self.pick_best_method(
                    &cls.methods,
                    &cls.descriptor,
                    cls.is_interface,
                    method_name,
                    arg_descs,
                    &mut best,
                );
                if best.as_ref().map_or(false, |(s, _, _, _)| *s == max_score) {
                    break;
                }
            }
        }

        if best.is_none() && to_internal_name(class_name) != "java/lang/Object" && !visited.contains("java/lang/Object") {
            if let Some(obj_cls) = self.get_class("java/lang/Object") {
                self.pick_best_method(
                    &obj_cls.methods,
                    &obj_cls.descriptor,
                    obj_cls.is_interface,
                    method_name,
                    arg_descs,
                    &mut best,
                );
            }
        }

        best.map(|(_, owner, is_iface, sig)| (owner, is_iface, sig))
    }

    /// Resolves a field on `class_name` (walking superclasses & interfaces).
    pub fn resolve_field(
        &mut self,
        class_name: &str,
        field_name: &str,
    ) -> Option<(String, JvmFieldSig)> {
        let mut current = Some(to_internal_name(class_name));
        let mut visited = HashSet::new();
        let mut ifaces = VecDeque::new();

        while let Some(cur_name) = current {
            if !visited.insert(cur_name.clone()) {
                break;
            }
            let Some(cls) = self.get_class(&cur_name) else {
                break;
            };
            if let Some(f) = cls.fields.iter().find(|f| f.name == field_name) {
                return Some((cls.descriptor.clone(), f.clone()));
            }
            for iface in &cls.interfaces {
                ifaces.push_back(iface.clone());
            }
            current = cls.super_internal_name;
        }

        while let Some(iface_name) = ifaces.pop_front() {
            if !visited.insert(iface_name.clone()) {
                continue;
            }
            let Some(cls) = self.get_class(&iface_name) else {
                continue;
            };
            if let Some(f) = cls.fields.iter().find(|f| f.name == field_name) {
                return Some((cls.descriptor.clone(), f.clone()));
            }
            for sub_iface in &cls.interfaces {
                ifaces.push_back(sub_iface.clone());
            }
        }
        None
    }
}

#[cfg(test)]
fn score_param_match(expected: &[String], actual: &[String]) -> Option<i32> {
    SdkIndex::new_empty().score_params(expected, actual)
}

#[derive(Clone)]
enum CpEntry {
    Utf8(String),
    Class(u16),
    Empty,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u1(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("EOF in classfile")?;
        self.pos += 1;
        Ok(b)
    }

    fn u2(&mut self) -> Result<u16, String> {
        let hi = self.u1()? as u16;
        let lo = self.u1()? as u16;
        Ok((hi << 8) | lo)
    }

    fn u4(&mut self) -> Result<u32, String> {
        let a = self.u2()? as u32;
        let b = self.u2()? as u32;
        Ok((a << 16) | b)
    }

    fn skip(&mut self, n: usize) -> Result<(), String> {
        if self.pos + n > self.data.len() {
            return Err("EOF skipping in classfile".to_string());
        }
        self.pos += n;
        Ok(())
    }

    fn skip_attributes(&mut self) -> Result<(), String> {
        let count = self.u2()?;
        for _ in 0..count {
            let _name_idx = self.u2()?;
            let len = self.u4()? as usize;
            self.skip(len)?;
        }
        Ok(())
    }
}

fn parse_classfile(data: &[u8]) -> Result<JvmClassInfo, String> {
    let mut r = Reader { data, pos: 0 };
    if r.u4()? != 0xCAFEBABE {
        return Err("Invalid classfile magic".to_string());
    }
    let _minor = r.u2()?;
    let _major = r.u2()?;

    let cp_count = r.u2()? as usize;
    let mut cp = vec![CpEntry::Empty; cp_count];
    let mut i = 1;
    while i < cp_count {
        let tag = r.u1()?;
        match tag {
            1 => {
                let len = r.u2()? as usize;
                let end = r.pos + len;
                let s = std::str::from_utf8(data.get(r.pos..end).ok_or("EOF in UTF8")?)
                    .unwrap_or("")
                    .to_string();
                r.pos = end;
                cp[i] = CpEntry::Utf8(s);
            }
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => r.skip(4)?,
            5 | 6 => {
                r.skip(8)?;
                i += 1; // Long/Double occupy 2 constant pool slots
            }
            7 => {
                let name_idx = r.u2()?;
                cp[i] = CpEntry::Class(name_idx);
            }
            8 | 16 | 19 | 20 => r.skip(2)?,
            15 => r.skip(3)?,
            other => return Err(format!("Unknown constant pool tag {}", other)),
        }
        i += 1;
    }

    let get_utf8 = |idx: u16| -> Result<String, String> {
        match cp.get(idx as usize) {
            Some(CpEntry::Utf8(s)) => Ok(s.clone()),
            _ => Err(format!("Expected UTF8 at cp#{}", idx)),
        }
    };
    let get_class_name = |idx: u16| -> Result<String, String> {
        match cp.get(idx as usize) {
            Some(CpEntry::Class(name_idx)) => get_utf8(*name_idx),
            _ => Err(format!("Expected Class at cp#{}", idx)),
        }
    };

    let access_flags = r.u2()?;
    let this_idx = r.u2()?;
    let super_idx = r.u2()?;

    let internal_name = get_class_name(this_idx)?;
    let super_internal_name = if super_idx == 0 {
        None
    } else {
        Some(get_class_name(super_idx)?)
    };

    let iface_count = r.u2()? as usize;
    let mut interfaces = Vec::with_capacity(iface_count);
    for _ in 0..iface_count {
        let iface_idx = r.u2()?;
        interfaces.push(get_class_name(iface_idx)?);
    }

    let fields_count = r.u2()?;
    let mut fields = Vec::with_capacity(fields_count as usize);
    for _ in 0..fields_count {
        let flags = r.u2()?;
        let name = get_utf8(r.u2()?)?;
        let descriptor = get_utf8(r.u2()?)?;
        r.skip_attributes()?;
        fields.push(JvmFieldSig {
            name,
            descriptor,
            is_static: (flags & ACC_STATIC) != 0,
            is_private: (flags & ACC_PRIVATE) != 0 || (flags & ACC_PUBLIC) == 0,
        });
    }

    let methods_count = r.u2()?;
    let mut methods = Vec::with_capacity(methods_count as usize);
    for _ in 0..methods_count {
        let flags = r.u2()?;
        let name = get_utf8(r.u2()?)?;
        let desc = get_utf8(r.u2()?)?;
        r.skip_attributes()?;
        if let Some((params, return_type)) = parse_method_descriptor(&desc) {
            methods.push(JvmMethodSig {
                name,
                params,
                return_type,
                is_static: (flags & ACC_STATIC) != 0,
                is_private: (flags & ACC_PRIVATE) != 0,
                is_public: (flags & ACC_PUBLIC) != 0,
            });
        }
    }

    Ok(JvmClassInfo {
        descriptor: format!("L{};", internal_name),
        internal_name,
        super_internal_name,
        interfaces,
        is_interface: (access_flags & ACC_INTERFACE) != 0,
        methods,
        fields,
    })
}

fn dex_class_to_jvm(cls: ParsedDexClass) -> JvmClassInfo {
    JvmClassInfo {
        internal_name: cls.internal_name,
        descriptor: cls.descriptor,
        super_internal_name: cls.super_internal_name,
        interfaces: cls.interfaces,
        is_interface: cls.is_interface,
        fields: cls
            .fields
            .into_iter()
            .map(|f| JvmFieldSig {
                name: f.name,
                descriptor: f.descriptor,
                is_static: f.is_static,
                is_private: f.is_private,
            })
            .collect(),
        methods: cls
            .methods
            .into_iter()
            .map(|m| JvmMethodSig {
                name: m.name,
                params: m.params,
                return_type: m.return_type,
                is_static: m.is_static,
                is_private: m.is_private,
                is_public: m.is_public,
            })
            .collect(),
    }
}

fn vis_tag(is_static: bool, is_private: bool) -> &'static str {
    match (is_static, is_private) {
        (true, false) => "S+",
        (true, true) => "S#",
        (false, false) => "+",
        (false, true) => "#",
    }
}

fn parse_vis_tag(tag: &str) -> (bool, bool) {
    let is_static = tag.starts_with('S');
    let is_private = !tag.ends_with('+');
    (is_static, is_private)
}

/// Parses a Synvra external stub file (`.sstub`) into class metadata.
pub fn parse_sstub(content: &str) -> Result<HashMap<String, JvmClassInfo>, String> {
    let mut classes = HashMap::new();
    let mut current: Option<JvmClassInfo> = None;

    for (line_no, raw) in content.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("C@ ").or_else(|| line.strip_prefix("C ")) {
            if let Some(prev) = current.take() {
                classes.insert(prev.internal_name.clone(), prev);
            }
            let is_interface = line.starts_with("C@ ");
            let (name_part, super_part) = match rest.split_once(" : ") {
                Some((n, s)) => (n.trim(), Some(s.trim().to_string())),
                None => (rest.trim(), None),
            };
            let internal = to_internal_name(name_part);
            current = Some(JvmClassInfo {
                descriptor: format!("L{};", internal),
                internal_name: internal,
                super_internal_name: super_part.filter(|s| !s.is_empty()),
                interfaces: Vec::new(),
                is_interface,
                methods: Vec::new(),
                fields: Vec::new(),
            });
            continue;
        }

        let Some(cls) = current.as_mut() else {
            return Err(format!(
                "Invalid .sstub at line {}: member before class declaration",
                line_no + 1
            ));
        };
        if let Some(iface) = line.strip_prefix("I ") {
            cls.interfaces.push(to_internal_name(iface.trim()));
        } else if let Some(fline) = line.strip_prefix("F ") {
            let mut parts = fline.split_whitespace();
            let vis = parts.next().unwrap_or("+");
            let name = parts.next().ok_or_else(|| format!("Bad field at line {}", line_no + 1))?;
            let descriptor = parts
                .next()
                .ok_or_else(|| format!("Missing field descriptor at line {}", line_no + 1))?;
            let (is_static, is_private) = parse_vis_tag(vis);
            cls.fields.push(JvmFieldSig {
                name: name.to_string(),
                descriptor: descriptor.to_string(),
                is_static,
                is_private,
            });
        } else if let Some(mline) = line.strip_prefix("M ") {
            let mut parts = mline.split_whitespace();
            let vis = parts.next().unwrap_or("+");
            let name = parts.next().ok_or_else(|| format!("Bad method at line {}", line_no + 1))?;
            let sig = parts
                .next()
                .ok_or_else(|| format!("Missing method descriptor at line {}", line_no + 1))?;
            let (params, return_type) = parse_method_descriptor(sig)
                .ok_or_else(|| format!("Invalid method descriptor '{}' at line {}", sig, line_no + 1))?;
            let (is_static, is_private) = parse_vis_tag(vis);
            cls.methods.push(JvmMethodSig {
                name: name.to_string(),
                params,
                return_type,
                is_static,
                is_private,
                is_public: !is_private,
            });
        }
    }
    if let Some(prev) = current {
        classes.insert(prev.internal_name.clone(), prev);
    }
    Ok(classes)
}

fn matches_prefix_filters(internal_name: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters.iter().any(|f| {
        let norm = to_internal_name(f);
        internal_name.starts_with(&norm)
    })
}

/// Generates a readable `.sstub` index file from `.apk`, `.dex`, `.jar`, or `.sstub`.
/// Returns the number of exported classes.
pub fn export_sstub(input: &Path, filters: &[String], output: &Path) -> Result<usize, String> {
    let mut collected: BTreeMap<String, JvmClassInfo> = BTreeMap::new();
    let ext = input
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "sstub" => {
            let text = fs::read_to_string(input)
                .map_err(|e| format!("Failed to read {}: {}", input.display(), e))?;
            for (name, cls) in parse_sstub(&text)? {
                if matches_prefix_filters(&name, filters) {
                    collected.insert(name, cls);
                }
            }
        }
        "dex" => {
            let data = fs::read(input)
                .map_err(|e| format!("Failed to read {}: {}", input.display(), e))?;
            let dex = DexIndex::from_bytes(data)?;
            let names: Vec<String> = dex
                .class_names()
                .filter(|n| matches_prefix_filters(n, filters))
                .map(String::from)
                .collect();
            for name in names {
                if let Some(cls) = dex.get_class(&name) {
                    collected.insert(name, dex_class_to_jvm(cls));
                }
            }
        }
        "apk" => {
            let file = File::open(input)
                .map_err(|e| format!("Failed to open {}: {}", input.display(), e))?;
            let mut archive = ZipArchive::new(file)
                .map_err(|e| format!("Failed to read {}: {}", input.display(), e))?;
            let mut dex_names = Vec::new();
            for i in 0..archive.len() {
                if let Ok(entry) = archive.by_index(i) {
                    let ename = entry.name().map(|s| s.to_string()).unwrap_or_default();
                    if ename.starts_with("classes") && ename.ends_with(".dex") {
                        dex_names.push(ename);
                    }
                }
            }
            dex_names.sort();
            for dex_name in dex_names {
                let mut entry = archive
                    .by_name(&dex_name)
                    .map_err(|e| format!("Failed to open {} in APK: {}", dex_name, e))?;
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| format!("Failed to read {} in APK: {}", dex_name, e))?;
                let dex = DexIndex::from_bytes(buf)?;
                let names: Vec<String> = dex
                    .class_names()
                    .filter(|n| matches_prefix_filters(n, filters))
                    .map(String::from)
                    .collect();
                for name in names {
                    if let Some(cls) = dex.get_class(&name) {
                        collected.insert(name, dex_class_to_jvm(cls));
                    }
                }
            }
        }
        _ => {
            let file = File::open(input)
                .map_err(|e| format!("Failed to open {}: {}", input.display(), e))?;
            let mut archive = ZipArchive::new(file)
                .map_err(|e| format!("Failed to read {}: {}", input.display(), e))?;
            for i in 0..archive.len() {
                let mut entry = archive
                    .by_index(i)
                    .map_err(|e| format!("Zip error reading index {}: {}", i, e))?;
                let ename = entry.name().map(|s| s.to_string()).unwrap_or_default();
                if !ename.ends_with(".class") || ename == "module-info.class" {
                    continue;
                }
                let internal = ename.trim_end_matches(".class");
                if !matches_prefix_filters(internal, filters) {
                    continue;
                }
                let mut bytes = Vec::with_capacity(entry.size() as usize);
                if entry.read_to_end(&mut bytes).is_ok() {
                    if let Ok(cls) = parse_classfile(&bytes) {
                        collected.insert(cls.internal_name.clone(), cls);
                    }
                }
            }
        }
    }

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create output directory {}: {}", parent.display(), e))?;
        }
    }
    let out_file = File::create(output)
        .map_err(|e| format!("Failed to create {}: {}", output.display(), e))?;
    let mut w = BufWriter::new(out_file);
    writeln!(w, "# SynvraStub v1 (source: {})", input.display())
        .map_err(|e| e.to_string())?;
    for cls in collected.values() {
        let prefix = if cls.is_interface { "C@" } else { "C" };
        match &cls.super_internal_name {
            Some(sup) => writeln!(w, "{} {} : {}", prefix, cls.internal_name, sup),
            None => writeln!(w, "{} {}", prefix, cls.internal_name),
        }
        .map_err(|e| e.to_string())?;
        for iface in &cls.interfaces {
            writeln!(w, "  I {}", iface).map_err(|e| e.to_string())?;
        }
        for f in &cls.fields {
            writeln!(
                w,
                "  F {} {} {}",
                vis_tag(f.is_static, f.is_private),
                f.name,
                f.descriptor
            )
            .map_err(|e| e.to_string())?;
        }
        for m in &cls.methods {
            writeln!(
                w,
                "  M {} {} ({}){}",
                vis_tag(m.is_static, m.is_private),
                m.name,
                m.params.join(""),
                m.return_type
            )
            .map_err(|e| e.to_string())?;
        }
    }
    w.flush().map_err(|e| e.to_string())?;
    Ok(collected.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_android_jar_classes() {
        let path = Path::new("android.jar");
        if !path.exists() {
            return;
        }
        let mut idx = SdkIndex::open(path).expect("android.jar must open");
        let build_ver = idx.resolve_field("android.os.Build$VERSION", "SDK_INT");
        assert!(build_ver.is_some(), "Should resolve Build$VERSION.SDK_INT");
        let (_, f) = build_ver.unwrap();
        assert_eq!(f.descriptor, "I");
        assert!(f.is_static);

        let log_i = idx.resolve_method(
            "android.util.Log",
            "i",
            &[
                "Ljava/lang/String;".to_string(),
                "Ljava/lang/String;".to_string(),
            ],
        );
        assert!(log_i.is_some(), "Should resolve Log.i(String, String)");
        let (_, _, sig) = log_i.unwrap();
        assert_eq!(sig.return_type, "I");
        assert!(sig.is_static);
    }

    #[test]
    fn test_score_param_match_widening_and_arrays() {
        let m = score_param_match(
            &["[F".to_string(), "F".to_string()],
            &["Ljava/lang/Object;".to_string(), "I".to_string()],
        );
        assert!(m.is_some());
    }

    #[test]
    fn test_sstub_roundtrip_and_apk_resolution() {
        let sstub_sample = "\
# SynvraStub test
C com/demo/CustomDrawable : android/graphics/drawable/Drawable
  F S+ TAG Ljava/lang/String;
  F # secret I
  M + makePath ()Landroid/graphics/Path;
  M S+ compute (IF)F
";
        let map = parse_sstub(sstub_sample).expect("parse sstub");
        assert_eq!(map.len(), 1);
        let dir = std::env::temp_dir().join("synvra_sdk_stub_test");
        fs::create_dir_all(&dir).unwrap();
        let stub_path = dir.join("demo.sstub");
        fs::write(&stub_path, sstub_sample).unwrap();

        let mut idx = SdkIndex::load_with_stubs(&[stub_path.clone()]).expect("load stubs");
        let (_, f_tag) = idx.resolve_field("com.demo.CustomDrawable", "TAG").unwrap();
        assert!(f_tag.is_static && !f_tag.is_private);
        let (_, f_sec) = idx.resolve_field("com.demo.CustomDrawable", "secret").unwrap();
        assert!(f_sec.is_private);
        let (_, _, comp) = idx
            .resolve_method("com.demo.CustomDrawable", "compute", &["I".into(), "I".into()])
            .expect("I->F overload match");
        assert_eq!(comp.return_type, "F");

        if Path::new("android.jar").exists() {
            // Cross-source inheritance: Drawable method resolved through custom stub!
            let cross = idx.resolve_method("com.demo.CustomDrawable", "getBounds", &[]);
            assert!(cross.is_some(), "Should walk from sstub to android.jar Drawable");
        }

        let apk_path = Path::new("exteraGram-full-universal-20261102.apk");
        if apk_path.exists() {
            let exported = dir.join("extera_subset.sstub");
            let count = export_sstub(
                apk_path,
                &["org/telegram/ui/ActionBar/MessageDrawable".to_string()],
                &exported,
            )
            .expect("export subset sstub");
            assert!(count >= 1);
            let mut idx2 = SdkIndex::load_with_stubs(&[exported]).expect("load exported sstub");
            let draw_m = idx2.resolve_method(
                "org.telegram.ui.ActionBar.MessageDrawable",
                "draw",
                &[
                    "Landroid/graphics/Canvas;".to_string(),
                    "Landroid/graphics/Paint;".to_string(),
                ],
            );
            assert!(draw_m.is_some(), "Should resolve MessageDrawable.draw from exported sstub");
        }
    }

    #[test]
    fn test_resolve_method_falls_back_to_object_and_unboxing_score() {
        if Path::new("android.jar").exists() {
            let mut idx = SdkIndex::open(Path::new("android.jar")).unwrap();
            let resolved = idx.resolve_method("com.custom.UserHookBridge", "getClass", &[]);
            let (owner, is_iface, sig) = resolved.expect("Should fall back to java/lang/Object.getClass()");
            assert_eq!(owner, "Ljava/lang/Object;");
            assert!(!is_iface);
            assert_eq!(sig.return_type, "Ljava/lang/Class;");
        }

        let obj_score = score_param_match(&["Ljava/lang/Object;".into()], &["Ljava/lang/Object;".into()]).unwrap();
        let unbox_score = score_param_match(&["I".into()], &["Ljava/lang/Object;".into()]).unwrap();
        assert!(obj_score > unbox_score, "Exact Object overload must outrank unboxing fallback");
        assert!(score_param_match(&["I".into()], &["Ljava/lang/Integer;".into()]).is_some());
    }

    #[test]
    fn test_subtype_param_resolution() {
        if !Path::new("android.jar").exists() {
            return;
        }
        let mut idx = SdkIndex::open(Path::new("android.jar")).unwrap();

        let (_, _, set_shader_bmp) = idx
            .resolve_method(
                "android.graphics.Paint",
                "setShader",
                &["Landroid/graphics/BitmapShader;".to_string()],
            )
            .expect("Paint.setShader(BitmapShader) should resolve via Shader superclass");
        assert_eq!(set_shader_bmp.params, vec!["Landroid/graphics/Shader;"]);
        assert_eq!(set_shader_bmp.return_type, "Landroid/graphics/Shader;");

        let (_, _, set_shader_grad) = idx
            .resolve_method(
                "android.graphics.Paint",
                "setShader",
                &["Landroid/graphics/LinearGradient;".to_string()],
            )
            .expect("Paint.setShader(LinearGradient) should resolve via Shader superclass");
        assert_eq!(set_shader_grad.params, vec!["Landroid/graphics/Shader;"]);

        let (_, _, set_cf) = idx
            .resolve_method(
                "android.graphics.Paint",
                "setColorFilter",
                &["Landroid/graphics/PorterDuffColorFilter;".to_string()],
            )
            .expect("Paint.setColorFilter(PorterDuffColorFilter) should resolve via ColorFilter superclass");
        assert_eq!(set_cf.params, vec!["Landroid/graphics/ColorFilter;"]);
        assert_eq!(set_cf.return_type, "Landroid/graphics/ColorFilter;");
    }
}
