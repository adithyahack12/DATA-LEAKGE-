import 'package:material_ui/material_ui.dart';

import '../config/app_config.dart';
import '../models/dlp_models.dart';
import '../services/api_client.dart';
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
        decoration: const BoxDecoration(
          gradient: RadialGradient(
            center: Alignment(0.0, -0.85),
            radius: 1.25,
            colors: [
              Color(0xFF102A21),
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
                child: Container(
                  padding: const EdgeInsets.all(26),
                  decoration: BoxDecoration(
                    color: SentinelColors.surface,
                    borderRadius: BorderRadius.circular(16),
                    border: Border.all(color: SentinelColors.border),
                    boxShadow: const [
                      BoxShadow(
                        color: Color(0x88000000),
                        blurRadius: 36,
                        offset: Offset(0, 18),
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
                          child: Container(
                            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                            decoration: BoxDecoration(
                              color: Colors.white,
                              borderRadius: BorderRadius.circular(20),
                              border: Border.all(
                                color: SentinelColors.cyan.withValues(alpha: 0.65),
                                width: 1.8,
                              ),
                              boxShadow: [
                                BoxShadow(
                                  color: SentinelColors.cyan.withValues(alpha: 0.28),
                                  blurRadius: 22,
                                ),
                              ],
                            ),
                            child: ClipRRect(
                              borderRadius: BorderRadius.circular(12),
                              child: Image.asset(
                                'assets/images/sentinel_logo.png',
                                width: 138,
                                fit: BoxFit.contain,
                              ),
                            ),
                          ),
                        ),
                        const SizedBox(height: 12),
                        Text(
                          'SentinelDLP',
                          textAlign: TextAlign.center,
                          style: theme.textTheme.titleMedium?.copyWith(
                            fontWeight: FontWeight.bold,
                            letterSpacing: 0.8,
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
                        const SizedBox(height: 22),
                        if (_showServerField) ...[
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
                          const SizedBox(height: 14),
                        ],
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
                      ],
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
