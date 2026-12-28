package agent

// User-facing output language (display language) selection. artex-global forces
// the agent's user-visible natural language to be written in one of five
// languages: English, Korean, Chinese, Spanish, or Japanese. The agent's "brain"
// (the benchmarked Chinese reasoning body, section [A]) is left verbatim
// regardless of language. What is decided here is only the language of the
// surface the user reads.

// OutputLanguage is a hook wired by the server so that this package returns the
// output-language code chosen in configuration (ARTEX_LANG in config, runtime
// settings KV): "en"/"ko"/"zh"/"es"/"ja". If nil or empty, the default below
// applies. Injected by the server in the same way as PromptOverride.
var OutputLanguage func() string

// Default output language when the server has not wired the hook (e.g. tests of
// the agent package alone). The default is Korean (it is the fallback for
// agent-package-only tests; in production the server wires the OutputLanguage
// hook to English, the config-layer default). English, Chinese, Spanish, and
// Japanese can be switched to via configuration.
const defaultOutputLang = "ko"

// SupportedOutputLangs is the list of output-language codes that can be
// switched to.
var SupportedOutputLangs = []string{"en", "ko", "zh", "es", "ja"}

// normalizeLang narrows a code outside the supported list to the default.
func normalizeLang(code string) string {
	for _, c := range SupportedOutputLangs {
		if c == code {
			return code
		}
	}
	return defaultOutputLang
}

// resolveOutputLang returns the output-language code currently in effect. It
// checks the server-wired hook first and falls back to the default.
func resolveOutputLang() string {
	if OutputLanguage != nil {
		if code := OutputLanguage(); code != "" {
			return normalizeLang(code)
		}
	}
	return defaultOutputLang
}

// langPhrase is the notation used inside the (English-written) directive when
// naming the language to write in. The native-script name is kept in
// parentheses so the model does not confuse which language is meant.
var langPhrase = map[string]string{
	"ko": "Korean (한국어)",
	"en": "English (English)",
	"zh": "Chinese (简体中文)",
	"es": "Spanish (Español)",
	"ja": "Japanese (日本語)",
}

// langBare is the short language name used when referring to it repeatedly
// inside the directive.
var langBare = map[string]string{
	"ko": "Korean",
	"en": "English",
	"zh": "Chinese",
	"es": "Spanish",
	"ja": "Japanese",
}
