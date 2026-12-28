import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../models/dlp_models.dart';
import '../services/api_client.dart';
import '../services/url_launcher_helper.dart';
import '../theme/sentinel_theme.dart';

class LoginScreen extends StatefulWidget {
  final String? initialBaseUrl;
  final Future<void> Function(AuthSession session) onAuthenticated;

  const LoginScreen({
    super.key,
    this.initialBaseUrl,
    required this.onAuthenticated,
  });

  @override
  State<LoginScreen> createState() => _LoginScreenState();
}

class _LoginScreenState extends State<LoginScreen> {
  final _formKey = GlobalKey<FormState>();
  late final TextEditingController _urlController;
  final _usernameController = TextEditingController();
  final _passwordController = TextEditingController();
  final _totpController = TextEditingController();

  bool _isRegisterMode = false;
  bool _isLoading = false;
  bool _obscurePassword = true;
  bool _showServerField = false;
  bool _mfaRequired = false;
  String? _errorMessage;

  @override
  void initState() {
    super.initState();
    _urlController = TextEditingController(
      text: widget.initialBaseUrl ?? AppConfig.defaultBaseUrl,
    );
  }

  @override
  void dispose() {
    _urlController.dispose();
    _usernameController.dispose();
    _passwordController.dispose();
    _totpController.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (!_formKey.currentState!.validate()) return;
    setState(() {
      _isLoading = true;
      _errorMessage = null;
    });

    final baseUrl = _urlController.text.trim();
    final username = _usernameController.text.trim();
    final password = _passwordController.text;
    final client = DlpApiClient(baseUrl: baseUrl);

    try {
      if (_isRegisterMode) {
        await client.register(username: username, password: password);
      }
      final session = await client.login(
        username: username,
        password: password,
        totpCode: _mfaRequired ? _totpController.text.trim() : null,
      );
      await widget.onAuthenticated(session);
    } on ApiException catch (err) {
      if (mounted) {
        setState(() {
          if (err.message.contains('MFA_REQUIRED')) {
            _mfaRequired = true;
          }
          _errorMessage = err.message;
        });
      }
    } catch (err) {
      if (mounted) {
        setState(
          () => _errorMessage = 'Unable to reach backend at $baseUrl. Check host/port and network.',
        );
      }
    } finally {
      if (mounted) {
        setState(() => _isLoading = false);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Scaffold(
      backgroundColor: SentinelColors.bg,
      body: Container(
        decoration: BoxDecoration(
          gradient: RadialGradient(
            center: const Alignment(0.0, -0.85),
            radius: 1.25,
            colors: [
              SentinelColors.isDark ? const Color(0xFF102A21) : const Color(0xFFE0F2FE),
              SentinelColors.bg,
            ],
          ),
        ),
        child: SafeArea(
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(24),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 420),
                child: TweenAnimationBuilder<double>(
                  tween: Tween<double>(begin: 0, end: 1),
                  duration: const Duration(milliseconds: 380),
                  curve: Curves.easeOutCubic,
                  builder: (context, anim, child) {
                    return Opacity(
                      opacity: 0.72 + (0.28 * anim),
                      child: Transform.translate(
                        offset: Offset(0, 12 * (1 - anim)),
                        child: child,
                      ),
                    );
                  },
                  child: Container(
                    padding: const EdgeInsets.all(26),
                    decoration: BoxDecoration(
                      color: SentinelColors.surface,
                      borderRadius: BorderRadius.circular(18),
                      border: Border.all(
                        color: SentinelColors.primary.withValues(alpha: 0.28),
                      ),
                      boxShadow: [
                        BoxShadow(
                          color: SentinelColors.isDark
                              ? const Color(0x88000000)
                              : const Color(0x1C0F172A),
                          blurRadius: 34,
                          offset: const Offset(0, 16),
                        ),
                        BoxShadow(
                          color: SentinelColors.primary.withValues(alpha: 0.12),
                          blurRadius: 24,
                          spreadRadius: -4,
                        ),
                      ],
                    ),
                    child: Form(
                    key: _formKey,
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Row(
                          mainAxisAlignment: MainAxisAlignment.end,
                          children: [
                            IconButton(
                              tooltip: 'Server Connection Options',
                              icon: Icon(
                                Icons.dns_outlined,
                                size: 18,
                                color: _showServerField
                                    ? SentinelColors.cyan
                                    : SentinelColors.textMuted,
                              ),
                              onPressed: () {
                                setState(() => _showServerField = !_showServerField);
                              },
                            ),
                          ],
                        ),
                        Center(
                          child: TweenAnimationBuilder<double>(
                            tween: Tween<double>(begin: 0.86, end: 1.0),
                            duration: const Duration(milliseconds: 480),
                            curve: Curves.easeOutBack,
                            builder: (context, scale, child) {
                              return Transform.scale(scale: scale, child: child);
                            },
                            child: Container(
                              width: 82,
                              height: 82,
                              decoration: BoxDecoration(
                                gradient: RadialGradient(
                                  colors: SentinelColors.isDark
                                      ? [const Color(0xFF11352A), const Color(0xFF08100E)]
                                      : [
                                          SentinelColors.primary.withValues(alpha: 0.2),
                                          SentinelColors.surface,
                                        ],
                                ),
                                borderRadius: BorderRadius.circular(22),
                                border: Border.all(
                                  color: SentinelColors.cyan.withValues(alpha: 0.65),
                                  width: 1.8,
                                ),
                                boxShadow: [
                                  BoxShadow(
                                    color: SentinelColors.cyan.withValues(alpha: 0.28),
                                    blurRadius: 24,
                                  ),
                                ],
                              ),
                              child: Stack(
                                alignment: Alignment.center,
                                children: [
                                  Icon(
                                    Icons.shield_outlined,
                                    size: 50,
                                    color: SentinelColors.cyan,
                                  ),
                                  Padding(
                                    padding: const EdgeInsets.only(top: 2),
                                    child: Icon(
                                      Icons.lock_rounded,
                                      size: 20,
                                      color: SentinelColors.primary,
                                    ),
                                  ),
                                ],
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(height: 14),
                        Text(
                          'SentinelDLP',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.headlineSmall?.copyWith(
                            fontWeight: FontWeight.w800,
                            letterSpacing: 0.6,
                            color: SentinelColors.textPrimary,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          'ASTRASENTINEX ENTERPRISE SOC',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.labelSmall?.copyWith(
                            letterSpacing: 1.4,
                            fontWeight: FontWeight.w700,
                            color: SentinelColors.cyan,
                          ),
                        ),
                        const SizedBox(height: 6),
                        Text(
                          'AI-Driven Data Leakage Prevention',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.bodyMedium?.copyWith(
                            color: SentinelColors.textMuted,
                          ),
                        ),
                        const SizedBox(height: 12),
                        Center(
                          child: InkWell(
                            borderRadius: BorderRadius.circular(20),
                            onTap: () => setState(() => _showServerField = !_showServerField),
                            child: Container(
                              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                              decoration: BoxDecoration(
                                color: SentinelColors.bg,
                                borderRadius: BorderRadius.circular(20),
                                border: Border.all(color: SentinelColors.border),
                              ),
                              child: Text(
                                'Server: ${_urlController.text.trim()}  •  Change',
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                style: TextStyle(fontSize: 10.5, color: SentinelColors.cyan),
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(height: 16),
                        AnimatedSize(
                          duration: const Duration(milliseconds: 220),
                          curve: Curves.easeOutCubic,
                          alignment: Alignment.topCenter,
                          child: _showServerField
                              ? Column(
                                  crossAxisAlignment: CrossAxisAlignment.stretch,
                                  children: [
                                    TextFormField(
                                      controller: _urlController,
                                      decoration: const InputDecoration(
                                        labelText: 'Server Endpoint',
                                        hintText: 'https://astrasentinex.onrender.com',
                                        prefixIcon: Icon(Icons.dns_outlined),
                                        border: OutlineInputBorder(),
                                      ),
                                      keyboardType: TextInputType.url,
                                      validator: (v) {
                                        if (v == null || v.trim().isEmpty) {
                                          return 'Enter the backend URL';
                                        }
                                        if (!v.trim().startsWith('http://') &&
                                            !v.trim().startsWith('https://')) {
                                          return 'URL must start with http:// or https://';
                                        }
                                        return null;
                                      },
                                    ),
                                    const SizedBox(height: 8),
                                    Wrap(
                                      spacing: 8,
                                      runSpacing: 6,
                                      children: [
                                        ActionChip(
                                          label: const Text('Render Cloud', style: TextStyle(fontSize: 11)),
                                          onPressed: () => setState(() {
                                            _urlController.text = AppConfig.renderCloudUrl;
                                          }),
                                        ),
                                        ActionChip(
                                          label: const Text('Auto / Local LAN', style: TextStyle(fontSize: 11)),
                                          onPressed: () => setState(() {
                                            _urlController.text = AppConfig.defaultBaseUrl;
                                          }),
                                        ),
                                      ],
                                    ),
                                    const SizedBox(height: 14),
                                  ],
                                )
                              : const SizedBox.shrink(),
                        ),
                        TextFormField(
                          controller: _usernameController,
                          decoration: const InputDecoration(
                            labelText: 'Analyst Username',
                            prefixIcon: Icon(Icons.person_outline),
                            border: OutlineInputBorder(),
                          ),
                          validator: (v) {
                            if (v == null || v.trim().length < 3) {
                              return 'Username must be at least 3 characters';
                            }
                            return null;
                          },
                        ),
                        const SizedBox(height: 14),
                        TextFormField(
                          controller: _passwordController,
                          obscureText: _obscurePassword,
                          decoration: InputDecoration(
                            labelText: 'Password',
                            prefixIcon: const Icon(Icons.lock_outline),
                            border: const OutlineInputBorder(),
                            suffixIcon: IconButton(
                              icon: Icon(
                                _obscurePassword
                                    ? Icons.visibility_outlined
                                    : Icons.visibility_off_outlined,
                              ),
                              onPressed: () {
                                setState(() => _obscurePassword = !_obscurePassword);
                              },
                            ),
                          ),
                          validator: (v) {
                            if (v == null || v.length < 4) {
                              return 'Password must be at least 4 characters';
                            }
                            return null;
                          },
                        ),
                        if (_mfaRequired) ...[
                          const SizedBox(height: 14),
                          TextFormField(
                            controller: _totpController,
                            decoration: const InputDecoration(
                              labelText: '6-Digit TOTP Authenticator Code',
                              prefixIcon: Icon(Icons.security_rounded),
                              border: OutlineInputBorder(),
                            ),
                            keyboardType: TextInputType.number,
                          ),
                        ],
                        if (_errorMessage != null) ...[
                          const SizedBox(height: 14),
                          Container(
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: SentinelColors.critical.withValues(alpha: 0.16),
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(color: SentinelColors.critical),
                            ),
                            child: Text(
                              _errorMessage!,
                              style: const TextStyle(color: Color(0xFFFCA5A5), fontSize: 13),
                            ),
                          ),
                        ],
                        const SizedBox(height: 20),
                        FilledButton(
                          onPressed: _isLoading ? null : _submit,
                          style: FilledButton.styleFrom(
                            backgroundColor: SentinelColors.primary,
                            foregroundColor: const Color(0xFF042218),
                            padding: const EdgeInsets.symmetric(vertical: 16),
                          ),
                          child: _isLoading
                              ? const SizedBox(
                                  height: 20,
                                  width: 20,
                                  child: CircularProgressIndicator(strokeWidth: 2),
                                )
                              : Text(
                                  _isRegisterMode ? 'Create Account & Sign In' : 'Sign In',
                                  style: const TextStyle(fontWeight: FontWeight.w700),
                                ),
                        ),
                        const SizedBox(height: 10),
                        TextButton(
                          onPressed: _isLoading
                              ? null
                              : () {
                                  setState(() {
                                    _isRegisterMode = !_isRegisterMode;
                                    _errorMessage = null;
                                  });
                                },
                          style: TextButton.styleFrom(foregroundColor: SentinelColors.cyan),
                          child: Text(
                            _isRegisterMode
                                ? 'Already registered? Sign In'
                                : 'First time? Register Analyst Account',
                          ),
                        ),
                        const SizedBox(height: 6),
                        OutlinedButton.icon(
                          onPressed: () async {
                            final messenger = ScaffoldMessenger.of(context);
                            final raw = _urlController.text.trim();
                            final base = raw.isEmpty ? AppConfig.defaultBaseUrl : raw.replaceAll(RegExp(r'/+$'), '');
                            final siteUrl = '$base/site/';
                            final ok = await openExternalWebUrl(siteUrl);
                            if (!ok && mounted) {
                              messenger.showSnackBar(
                                SnackBar(content: Text('Website URL: $siteUrl')),
                              );
                            }
                          },
                          icon: const Icon(Icons.public_rounded, size: 17),
                          label: const Text('Open AstraSentinex Website'),
                        ),
                      ],
                    ),
                  ),
                ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
