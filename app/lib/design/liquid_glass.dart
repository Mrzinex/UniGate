import 'dart:math' as math;
import 'dart:ui';

import 'package:flutter/material.dart';

/// Liquid Glass design system, inspired by iOS 26.
///
/// Translucent refractive surfaces float over animated color blobs:
/// backdrop blur + saturation, a specular top edge highlight, deep soft
/// shadows, large continuous-corner radii and springy motion. Every
/// palette below is a complete [GlassPalette] so the whole app —
/// background, glass, accents — re-skins from one setting.
class GlassPalette {
  const GlassPalette({
    required this.id,
    required this.brightness,
    required this.seed,
    required this.background,
    required this.blobs,
    required this.glassTint,
    required this.glassBorder,
  });

  final String id;
  final Brightness brightness;
  final Color seed;
  final List<Color> background;
  final List<Color> blobs;
  final Color glassTint;
  final Color glassBorder;

  bool get isDark => brightness == Brightness.dark;
}

/// Built-in palettes. `system`/`light`/`dark` keep their historical
/// meaning; the named palettes are fixed-look themes.
abstract final class GlassPalettes {
  static const midnight = GlassPalette(
    id: 'midnight',
    brightness: Brightness.dark,
    seed: Color(0xFF8E8EA3),
    background: <Color>[
      Color(0xFF000000),
      Color(0xFF0A0A0F),
      Color(0xFF12121C)
    ],
    blobs: <Color>[Color(0xFF3A3A4A), Color(0xFF1C1C28), Color(0xFF2A2A3E)],
    glassTint: Color(0x1FFFFFFF),
    glassBorder: Color(0x33FFFFFF),
  );

  static const indigo = GlassPalette(
    id: 'indigo',
    brightness: Brightness.dark,
    seed: Color(0xFF5E5CE6),
    background: <Color>[
      Color(0xFF0B0620),
      Color(0xFF1B0F4B),
      Color(0xFF12082E)
    ],
    blobs: <Color>[Color(0xFF5E5CE6), Color(0xFFBF5AF2), Color(0xFF0A84FF)],
    glassTint: Color(0x24FFFFFF),
    glassBorder: Color(0x40FFFFFF),
  );

  static const petroleum = GlassPalette(
    id: 'petroleum',
    brightness: Brightness.dark,
    seed: Color(0xFF0E7C86),
    background: <Color>[
      Color(0xFF02181C),
      Color(0xFF06333B),
      Color(0xFF04222A)
    ],
    blobs: <Color>[Color(0xFF0E7C86), Color(0xFF64D2FF), Color(0xFF30D158)],
    glassTint: Color(0x22FFFFFF),
    glassBorder: Color(0x3DFFFFFF),
  );

  static const cream = GlassPalette(
    id: 'cream',
    brightness: Brightness.light,
    seed: Color(0xFFB07D4F),
    background: <Color>[
      Color(0xFFFFF8EC),
      Color(0xFFF7EAD2),
      Color(0xFFFFF3E0)
    ],
    blobs: <Color>[Color(0xFFFFD9A0), Color(0xFFFFB4A2), Color(0xFFE8D8B0)],
    glassTint: Color(0x59FFFFFF),
    glassBorder: Color(0x66FFFFFF),
  );

  static const rose = GlassPalette(
    id: 'rose',
    brightness: Brightness.dark,
    seed: Color(0xFFFF375F),
    background: <Color>[
      Color(0xFF1C0510),
      Color(0xFF3B0A1E),
      Color(0xFF24061A)
    ],
    blobs: <Color>[Color(0xFFFF375F), Color(0xFFFF6482), Color(0xFFBF5AF2)],
    glassTint: Color(0x22FFFFFF),
    glassBorder: Color(0x3DFFFFFF),
  );

  static const forest = GlassPalette(
    id: 'forest',
    brightness: Brightness.dark,
    seed: Color(0xFF30D158),
    background: <Color>[
      Color(0xFF04160B),
      Color(0xFF0A2E18),
      Color(0xFF06200F)
    ],
    blobs: <Color>[Color(0xFF30D158), Color(0xFF64D2FF), Color(0xFFA3E635)],
    glassTint: Color(0x20FFFFFF),
    glassBorder: Color(0x38FFFFFF),
  );

  static const ocean = GlassPalette(
    id: 'ocean',
    brightness: Brightness.dark,
    seed: Color(0xFF0A84FF),
    background: <Color>[
      Color(0xFF000B1E),
      Color(0xFF002A5C),
      Color(0xFF001233)
    ],
    blobs: <Color>[Color(0xFF0A84FF), Color(0xFF64D2FF), Color(0xFF5E5CE6)],
    glassTint: Color(0x22FFFFFF),
    glassBorder: Color(0x3DFFFFFF),
  );

  static const aurora = GlassPalette(
    id: 'aurora',
    brightness: Brightness.dark,
    seed: Color(0xFF64D2FF),
    background: <Color>[
      Color(0xFF020617),
      Color(0xFF0B2A3C),
      Color(0xFF1A0B2E)
    ],
    blobs: <Color>[Color(0xFF30D158), Color(0xFF64D2FF), Color(0xFFBF5AF2)],
    glassTint: Color(0x20FFFFFF),
    glassBorder: Color(0x38FFFFFF),
  );

  static const sunset = GlassPalette(
    id: 'sunset',
    brightness: Brightness.dark,
    seed: Color(0xFFFF9F0A),
    background: <Color>[
      Color(0xFF1C0A02),
      Color(0xFF4A1503),
      Color(0xFF2E0A2E)
    ],
    blobs: <Color>[Color(0xFFFF9F0A), Color(0xFFFF375F), Color(0xFFFFD60A)],
    glassTint: Color(0x22FFFFFF),
    glassBorder: Color(0x3DFFFFFF),
  );

  static const lavender = GlassPalette(
    id: 'lavender',
    brightness: Brightness.light,
    seed: Color(0xFF7D5BA6),
    background: <Color>[
      Color(0xFFF4EFFF),
      Color(0xFFE4D9FF),
      Color(0xFFFDEBFF)
    ],
    blobs: <Color>[Color(0xFFB79CED), Color(0xFFFFB4D9), Color(0xFF9AD1FF)],
    glassTint: Color(0x59FFFFFF),
    glassBorder: Color(0x66FFFFFF),
  );

  static const snow = GlassPalette(
    id: 'snow',
    brightness: Brightness.light,
    seed: Color(0xFF0A84FF),
    background: <Color>[
      Color(0xFFFFFFFF),
      Color(0xFFF2F7FF),
      Color(0xFFEAF3FF)
    ],
    blobs: <Color>[Color(0xFFBFE0FF), Color(0xFFD9F2E6), Color(0xFFFFE3EC)],
    glassTint: Color(0x66FFFFFF),
    glassBorder: Color(0x80FFFFFF),
  );

  static const all = <GlassPalette>[
    midnight,
    indigo,
    petroleum,
    cream,
    rose,
    forest,
    ocean,
    aurora,
    sunset,
    lavender,
    snow,
  ];

  /// Resolves a persisted theme choice to a palette. Legacy values:
  /// `dark` → petroleum-dark look, `light` → cream, `system` follows
  /// the platform brightness.
  static GlassPalette resolve(String choice, Brightness platform) {
    for (final palette in all) {
      if (palette.id == choice) return palette;
    }
    return switch (choice) {
      'light' => cream,
      'dark' => petroleum,
      _ => platform == Brightness.dark ? petroleum : cream,
    };
  }
}

extension GlassPaletteTheme on GlassPalette {
  ThemeData toThemeData() {
    final scheme = ColorScheme.fromSeed(
      seedColor: seed,
      brightness: brightness,
    );
    final onSurface = scheme.onSurface;
    return ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      // The shell paints the animated glass background; screens and
      // app bars stay transparent so the blobs refract through them.
      scaffoldBackgroundColor: Colors.transparent,
      visualDensity: VisualDensity.standard,
      // Apple HIG type scale: tight tracking on large titles,
      // generous line height on body copy.
      textTheme: TextTheme(
        displayLarge: TextStyle(
            color: onSurface,
            fontSize: 34,
            fontWeight: FontWeight.w800,
            letterSpacing: -0.8,
            height: 1.1),
        headlineMedium: TextStyle(
            color: onSurface,
            fontSize: 22,
            fontWeight: FontWeight.w700,
            letterSpacing: -0.4),
        titleMedium: TextStyle(
            color: onSurface,
            fontSize: 17,
            fontWeight: FontWeight.w600,
            letterSpacing: -0.2),
        bodyMedium: TextStyle(color: onSurface, fontSize: 15, height: 1.35),
        bodySmall: TextStyle(
            color: scheme.onSurfaceVariant, fontSize: 13, height: 1.35),
        labelLarge: TextStyle(
            color: onSurface, fontSize: 15, fontWeight: FontWeight.w600),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: glassTint,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(28),
          side: BorderSide(color: glassBorder),
        ),
      ),
      bottomSheetTheme: BottomSheetThemeData(
        backgroundColor: glassTint,
        shape: const RoundedRectangleBorder(
          borderRadius: BorderRadius.vertical(top: Radius.circular(32)),
        ),
      ),
      appBarTheme: AppBarTheme(
        backgroundColor: Colors.transparent,
        foregroundColor: onSurface,
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
        titleTextStyle: TextStyle(
          color: onSurface,
          fontSize: 28,
          fontWeight: FontWeight.w700,
          letterSpacing: -0.5,
        ),
      ),
      cardTheme: CardThemeData(
        color: glassTint,
        elevation: 0,
        margin: const EdgeInsets.symmetric(vertical: 5),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(24),
          side: BorderSide(color: glassBorder),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          minimumSize: const Size(48, 52),
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(999),
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
      ),
      iconButtonTheme: IconButtonThemeData(
        style: IconButton.styleFrom(minimumSize: const Size(48, 48)),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: glassTint,
        side: BorderSide(color: glassBorder),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(999),
        ),
        padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
      ),
      listTileTheme: const ListTileThemeData(minTileHeight: 56),
      snackBarTheme: SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
        backgroundColor: glassTint,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(20),
          side: BorderSide(color: glassBorder),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: glassTint,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(18),
          borderSide: BorderSide(color: glassBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(18),
          borderSide: BorderSide(color: glassBorder),
        ),
      ),
      switchTheme: SwitchThemeData(
        thumbColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected)
              ? Colors.white
              : scheme.onSurfaceVariant,
        ),
        trackColor: WidgetStateProperty.resolveWith(
          (states) => states.contains(WidgetState.selected)
              ? scheme.primary
              : glassTint,
        ),
      ),
      sliderTheme: SliderThemeData(
        activeTrackColor: scheme.primary,
        thumbColor: Colors.white,
        overlayColor: scheme.primary.withValues(alpha: 0.15),
      ),
      dividerTheme: DividerThemeData(color: glassBorder, thickness: 0.6),
    );
  }
}

/// Animated gradient + drifting color blobs behind the glass.
class GlassBackground extends StatefulWidget {
  const GlassBackground(
      {super.key, required this.palette, required this.child});

  final GlassPalette palette;
  final Widget child;

  @override
  State<GlassBackground> createState() => _GlassBackgroundState();
}

class _GlassBackgroundState extends State<GlassBackground>
    with SingleTickerProviderStateMixin {
  late final AnimationController _controller = AnimationController(
    vsync: this,
    duration: const Duration(seconds: 24),
  )..repeat(reverse: true);

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final palette = widget.palette;
    return DecoratedBox(
      decoration: BoxDecoration(
        gradient: LinearGradient(
          begin: Alignment.topLeft,
          end: Alignment.bottomRight,
          colors: palette.background,
        ),
      ),
      child: Stack(
        children: <Widget>[
          Positioned.fill(
            child: AnimatedBuilder(
              animation: _controller,
              builder: (context, _) {
                final t = _controller.value;
                return CustomPaint(
                  painter: _BlobPainter(palette.blobs, t),
                );
              },
            ),
          ),
          widget.child,
        ],
      ),
    );
  }
}

class _BlobPainter extends CustomPainter {
  _BlobPainter(this.colors, this.t);

  final List<Color> colors;
  final double t;

  @override
  void paint(Canvas canvas, Size size) {
    final spots = <(double, double, double)>[
      (0.12 + 0.10 * math.sin(t * math.pi * 2), 0.08, 0.55),
      (0.88 - 0.08 * math.cos(t * math.pi * 2), 0.82, 0.50),
      (0.62 + 0.06 * math.sin(t * math.pi * 2 + 2), 0.42, 0.38),
    ];
    for (var i = 0; i < spots.length; i++) {
      final (fx, fy, fr) = spots[i];
      final center = Offset(size.width * fx, size.height * fy);
      final radius = size.shortestSide * fr;
      final color = colors[i % colors.length];
      final paint = Paint()
        ..shader = RadialGradient(
          colors: <Color>[
            color.withValues(alpha: 0.55),
            color.withValues(alpha: 0.0),
          ],
        ).createShader(Rect.fromCircle(center: center, radius: radius));
      canvas.drawCircle(center, radius, paint);
    }
  }

  @override
  bool shouldRepaint(_BlobPainter old) => old.t != t || old.colors != colors;
}

/// A refractive glass surface: backdrop blur, specular top edge,
/// hairline border and a deep soft shadow.
class GlassCard extends StatelessWidget {
  const GlassCard({
    super.key,
    required this.palette,
    required this.child,
    this.padding = const EdgeInsets.all(18),
    this.radius = 28,
    this.onTap,
  });

  final GlassPalette palette;
  final Widget child;
  final EdgeInsetsGeometry padding;
  final double radius;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    final borderRadius = BorderRadius.circular(radius);
    final surface = ClipRRect(
      borderRadius: borderRadius,
      child: BackdropFilter(
        filter: ImageFilter.blur(sigmaX: 22, sigmaY: 22),
        child: DecoratedBox(
          decoration: BoxDecoration(
            gradient: LinearGradient(
              begin: Alignment.topLeft,
              end: Alignment.bottomRight,
              colors: <Color>[
                palette.glassTint,
                palette.glassTint.withValues(alpha: 0.04),
              ],
            ),
            borderRadius: borderRadius,
            border: Border.all(color: palette.glassBorder),
            boxShadow: <BoxShadow>[
              BoxShadow(
                color: Colors.black.withValues(alpha: 0.28),
                blurRadius: 36,
                offset: const Offset(0, 18),
              ),
              // Specular top edge.
              BoxShadow(
                color: Colors.white.withValues(alpha: 0.35),
                blurRadius: 1,
                offset: const Offset(0, 1),
              ),
            ],
          ),
          child: Padding(padding: padding, child: child),
        ),
      ),
    );
    if (onTap == null) return surface;
    return Material(
      color: Colors.transparent,
      child: InkWell(
        onTap: onTap,
        borderRadius: borderRadius,
        child: surface,
      ),
    );
  }
}

/// Floating pill navigation bar in the iOS Liquid Glass style.
class GlassNavBar extends StatelessWidget {
  const GlassNavBar({
    super.key,
    required this.palette,
    required this.index,
    required this.onChanged,
    required this.items,
  });

  final GlassPalette palette;
  final int index;
  final ValueChanged<int> onChanged;
  final List<({IconData icon, IconData selectedIcon, String label})> items;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Padding(
      padding: const EdgeInsets.fromLTRB(20, 0, 20, 18),
      child: GlassCard(
        palette: palette,
        radius: 999,
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
        child: Row(
          children: <Widget>[
            for (var i = 0; i < items.length; i++)
              Expanded(
                child: AnimatedContainer(
                  duration: const Duration(milliseconds: 320),
                  curve: Curves.easeOutBack,
                  decoration: BoxDecoration(
                    color: i == index
                        ? scheme.primary.withValues(alpha: 0.22)
                        : Colors.transparent,
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(
                      color:
                          i == index ? palette.glassBorder : Colors.transparent,
                    ),
                  ),
                  child: InkWell(
                    onTap: () => onChanged(i),
                    borderRadius: BorderRadius.circular(999),
                    child: Padding(
                      padding: const EdgeInsets.symmetric(vertical: 8),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: <Widget>[
                          Icon(
                            i == index ? items[i].selectedIcon : items[i].icon,
                            color: i == index
                                ? scheme.primary
                                : scheme.onSurfaceVariant,
                          ),
                          const SizedBox(height: 2),
                          Text(
                            items[i].label,
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: i == index
                                  ? FontWeight.w700
                                  : FontWeight.w500,
                              color: i == index
                                  ? scheme.primary
                                  : scheme.onSurfaceVariant,
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
