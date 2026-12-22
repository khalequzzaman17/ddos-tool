package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
)

// Supported HTTP request profile modes.
const (
	ProfileNormal    = "normal"
	ProfileRandomAll = "random-all"
	ProfileBrowser   = "browser"
	ProfileSEOBot    = "seo-bot"
	ProfileAIBot     = "ai-bot"
	ProfileSocialBot = "social-bot"
	ProfileMulti     = "multi"
	ProfileCustom    = "custom"
)

// AgentEntry describes a single browser or bot User-Agent preset.
type AgentEntry struct {
	ID        string
	Name      string
	Category  string
	UserAgent string
	IsBrowser bool
}

var agentCatalog = []AgentEntry{
	// Browsers / Devices
	{ID: "chrome-mac", Name: "Chrome (macOS)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
	{ID: "chrome-win", Name: "Chrome (Windows)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
	{ID: "chrome-linux", Name: "Chrome (Linux)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"},
	{ID: "chrome-android", Name: "Chrome Mobile (Android)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"},
	{ID: "firefox-win", Name: "Firefox (Windows)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"},
	{ID: "firefox-mac", Name: "Firefox (macOS)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:133.0) Gecko/20100101 Firefox/133.0"},
	{ID: "firefox-linux", Name: "Firefox (Linux)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"},
	{ID: "safari-mac", Name: "Safari (macOS)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15"},
	{ID: "safari-ios", Name: "Safari Mobile (iPhone)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"},
	{ID: "safari-ipad", Name: "Safari (iPadOS)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (iPad; CPU OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"},
	{ID: "edge-win", Name: "Microsoft Edge (Windows)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"},
	{ID: "edge-mac", Name: "Microsoft Edge (macOS)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"},
	{ID: "opera-win", Name: "Opera (Windows)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 OPR/115.0.0.0"},
	{ID: "samsung-browser", Name: "Samsung Internet (Android)", Category: ProfileBrowser, IsBrowser: true, UserAgent: "Mozilla/5.0 (Linux; Android 14; SM-S928B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36"},

	// SEO / Search Bots
	{ID: "googlebot", Name: "Googlebot (Desktop)", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
	{ID: "googlebot-mobile", Name: "Googlebot (Smartphone)", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
	{ID: "googlebot-image", Name: "Googlebot-Image", Category: ProfileSEOBot, UserAgent: "Googlebot-Image/1.0"},
	{ID: "bingbot", Name: "Bingbot", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"},
	{ID: "duckduckbot", Name: "DuckDuckBot", Category: ProfileSEOBot, UserAgent: "DuckDuckBot/1.1; (+http://duckduckgo.com/duckbot.html)"},
	{ID: "yandexbot", Name: "YandexBot", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)"},
	{ID: "baiduspider", Name: "Baiduspider", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)"},
	{ID: "applebot", Name: "Applebot", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)"},
	{ID: "sogou", Name: "Sogou Web Spider", Category: ProfileSEOBot, UserAgent: "Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)"},
	{ID: "seznambot", Name: "SeznamBot", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (compatible; SeznamBot/4.0; +http://napoveda.seznam.cz/seznambot-intro/)"},
	{ID: "yeti", Name: "Naver Yeti", Category: ProfileSEOBot, UserAgent: "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)"},

	// AI / LLM Bots
	{ID: "gptbot", Name: "OpenAI GPTBot", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"},
	{ID: "oai-searchbot", Name: "OpenAI OAI-SearchBot", Category: ProfileAIBot, UserAgent: "OAI-SearchBot/1.0; +https://openai.com/searchbot"},
	{ID: "chatgpt-user", Name: "OpenAI ChatGPT-User", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot"},
	{ID: "claudebot", Name: "Anthropic ClaudeBot", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"},
	{ID: "claude-web", Name: "Anthropic Claude-Web", Category: ProfileAIBot, UserAgent: "Claude-Web/1.0 (+https://www.anthropic.com)"},
	{ID: "anthropic-ai", Name: "Anthropic-AI", Category: ProfileAIBot, UserAgent: "anthropic-ai"},
	{ID: "perplexitybot", Name: "PerplexityBot", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"},
	{ID: "google-extended", Name: "Google-Extended (Gemini)", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 (compatible; Google-Extended/1.0; +https://developers.google.com/search/docs/crawling-indexing/overview-google-crawlers)"},
	{ID: "ccbot", Name: "Common Crawl (CCBot)", Category: ProfileAIBot, UserAgent: "CCBot/2.0 (https://commoncrawl.org/faq/)"},
	{ID: "bytespider", Name: "ByteDance Bytespider", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)"},
	{ID: "meta-external", Name: "Meta-ExternalAgent", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 (compatible; Meta-ExternalAgent/1.0; +https://developers.facebook.com/docs/sharing/webmasters/crawler)"},
	{ID: "cohere-ai", Name: "Cohere-AI", Category: ProfileAIBot, UserAgent: "cohere-ai"},
	{ID: "amazonbot", Name: "Amazonbot", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)"},
	{ID: "diffbot", Name: "Diffbot", Category: ProfileAIBot, UserAgent: "Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US; rv:1.9.1.2) Gecko/20090729 Firefox/3.5.2 (+http://www.diffbot.com)"},

	// Social / Link Preview / Monitoring Bots
	{ID: "facebookbot", Name: "Facebook ExternalHit", Category: ProfileSocialBot, UserAgent: "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"},
	{ID: "twitterbot", Name: "Twitterbot / X", Category: ProfileSocialBot, UserAgent: "Twitterbot/1.0"},
	{ID: "linkedinbot", Name: "LinkedInBot", Category: ProfileSocialBot, UserAgent: "LinkedInBot/1.0 (compatible; Mozilla/5.0; Apache-HttpClient +http://www.linkedin.com)"},
	{ID: "slackbot", Name: "Slackbot-LinkExpanding", Category: ProfileSocialBot, UserAgent: "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)"},
	{ID: "discordbot", Name: "Discordbot", Category: ProfileSocialBot, UserAgent: "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)"},
	{ID: "telegrambot", Name: "TelegramBot", Category: ProfileSocialBot, UserAgent: "TelegramBot (like TwitterBot)"},
	{ID: "whatsapp", Name: "WhatsApp", Category: ProfileSocialBot, UserAgent: "WhatsApp/2.23.20.0 A"},
	{ID: "uptimerobot", Name: "UptimeRobot", Category: ProfileSocialBot, UserAgent: "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"},
	{ID: "pingdom", Name: "Pingdom Bot", Category: ProfileSocialBot, UserAgent: "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)"},
}

// normalizeHTTPProfile validates and normalizes a profile name.
func normalizeHTTPProfile(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", ProfileNormal:
		return ProfileNormal
	case ProfileRandomAll, "random", "all":
		return ProfileRandomAll
	case ProfileBrowser, "device", "browsers":
		return ProfileBrowser
	case ProfileSEOBot, "seo", "search-bot":
		return ProfileSEOBot
	case ProfileAIBot, "ai", "llm-bot":
		return ProfileAIBot
	case ProfileSocialBot, "social", "monitor-bot":
		return ProfileSocialBot
	case ProfileMulti, "single", "selected":
		return ProfileMulti
	case ProfileCustom:
		return ProfileCustom
	default:
		return ProfileNormal
	}
}

func randomIndex(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// resolveAgentPool returns the active list of AgentEntry items for the given profile and selected IDs.
func resolveAgentPool(profile string, selectedIDs []string) []AgentEntry {
	norm := normalizeHTTPProfile(profile)
	switch norm {
	case ProfileRandomAll:
		out := make([]AgentEntry, len(agentCatalog))
		copy(out, agentCatalog)
		return out
	case ProfileBrowser, ProfileSEOBot, ProfileAIBot, ProfileSocialBot:
		var out []AgentEntry
		for _, a := range agentCatalog {
			if a.Category == norm {
				out = append(out, a)
			}
		}
		return out
	case ProfileMulti:
		if len(selectedIDs) == 0 {
			return nil
		}
		want := make(map[string]bool)
		for _, id := range selectedIDs {
			want[strings.ToLower(strings.TrimSpace(id))] = true
		}
		var out []AgentEntry
		for _, a := range agentCatalog {
			if want[strings.ToLower(a.ID)] {
				out = append(out, a)
			}
		}
		return out
	default:
		return nil
	}
}

// parseAgentSelection parses comma-separated 1-based indices or agent IDs (e.g. "1,5,gptbot").
func parseAgentSelection(input string) ([]string, error) {
	parts := strings.Split(input, ",")
	seen := make(map[string]bool)
	var ids []string

	byID := make(map[string]AgentEntry, len(agentCatalog))
	for _, a := range agentCatalog {
		byID[strings.ToLower(a.ID)] = a
	}

	for _, raw := range parts {
		token := strings.TrimSpace(raw)
		if token == "" {
			continue
		}
		if idx, err := strconv.Atoi(token); err == nil {
			if idx < 1 || idx > len(agentCatalog) {
				return nil, fmt.Errorf("agent index %d out of range (1-%d)", idx, len(agentCatalog))
			}
			id := agentCatalog[idx-1].ID
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
			continue
		}
		if a, ok := byID[strings.ToLower(token)]; ok {
			if !seen[a.ID] {
				seen[a.ID] = true
				ids = append(ids, a.ID)
			}
			continue
		}
		return nil, fmt.Errorf("unknown agent ID %q (use -list-agents to view valid IDs)", token)
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("no valid agents selected")
	}
	return ids, nil
}

// printAgentCatalog prints all available browsers and bots with their index and ID.
func printAgentCatalog() {
	printColor(colorCyan, fmt.Sprintf("\n📚 Available Browser & Bot Agents (%d total):\n", len(agentCatalog)))
	currentCat := ""
	for i, a := range agentCatalog {
		if a.Category != currentCat {
			currentCat = a.Category
			printColor(colorYellow, fmt.Sprintf("\n  [%s]\n", strings.ToUpper(currentCat)))
		}
		fmt.Printf("  %2d. %-18s %s\n", i+1, a.ID, a.Name)
	}
	fmt.Println()
}

// applyHTTPProfile sets User-Agent and standard headers on req based on the selected profile & order.
func applyHTTPProfile(req *http.Request, profile string, customUA string, seq int) {
	norm := normalizeHTTPProfile(profile)
	if norm == ProfileNormal {
		return
	}
	if norm == ProfileCustom {
		if strings.TrimSpace(customUA) != "" {
			req.Header.Set("User-Agent", customUA)
		}
		return
	}

	pool := resolveAgentPool(norm, config.SelectedAgents)
	if len(pool) == 0 {
		return
	}

	var chosen AgentEntry
	if strings.EqualFold(config.AgentOrder, "round-robin") {
		idx := seq % len(pool)
		if idx < 0 {
			idx = -idx
		}
		chosen = pool[idx]
	} else {
		chosen = pool[randomIndex(len(pool))]
	}

	req.Header.Set("User-Agent", chosen.UserAgent)
	if chosen.IsBrowser {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Cache-Control", "no-cache")
		req.Header.Set("Upgrade-Insecure-Requests", "1")
	} else {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
}

// selectHTTPProfileMenu lets the user pick random, category, single, multiple, or custom HTTP profiles.
func selectHTTPProfileMenu() {
	printColor(colorBlue, "\n🎭 Select HTTP Request Profile (WAF / Bot / Rate-Limit Check):\n")
	fmt.Println("1. Normal (Default Go HTTP client)")
	fmt.Printf("2. Randomize Across ALL (%d Browsers + SEO + AI + Social Bots)\n", len(agentCatalog))
	fmt.Println("3. Browser / Device Pool (Chrome, Firefox, Safari, Edge, Opera, Mobile)")
	fmt.Println("4. SEO / Search Bots Pool (Googlebot, Bingbot, Yandex, Baidu, Applebot...)")
	fmt.Println("5. AI / LLM Bots Pool (GPTBot, ClaudeBot, Perplexity, Bytespider, CCBot...)")
	fmt.Println("6. Social / Monitor Bots Pool (Facebook, Twitter, LinkedIn, Slack, Discord...)")
	fmt.Println("7. Specific Single or Multiple Agents (pick 1 or comma-separated list)")
	fmt.Println("8. Custom User-Agent")

	choice := validateInt("Select profile (1-8): ", 1, 8)
	switch choice {
	case 1:
		config.HTTPProfile = ProfileNormal
	case 2:
		config.HTTPProfile = ProfileRandomAll
	case 3:
		config.HTTPProfile = ProfileBrowser
	case 4:
		config.HTTPProfile = ProfileSEOBot
	case 5:
		config.HTTPProfile = ProfileAIBot
	case 6:
		config.HTTPProfile = ProfileSocialBot
	case 7:
		printAgentCatalog()
		sel := readLine("Enter single or comma-separated numbers/IDs (e.g. 15 or 1,15,26): ")
		ids, err := parseAgentSelection(sel)
		if err != nil {
			errorMsg(fmt.Sprintf("Invalid selection: %v — falling back to normal", err))
			config.HTTPProfile = ProfileNormal
			return
		}
		config.HTTPProfile = ProfileMulti
		config.SelectedAgents = ids
	case 8:
		config.HTTPProfile = ProfileCustom
		ua := readLine("Enter Custom User-Agent: ")
		config.CustomUserAgent = ua
	}

	if choice >= 2 && choice <= 7 {
		ord := readLine("Selection strategy: 1. Random per request (default)  2. Round-robin: ")
		if strings.TrimSpace(ord) == "2" {
			config.AgentOrder = "round-robin"
		} else {
			config.AgentOrder = "random"
		}
	}

	info(fmt.Sprintf("Using HTTP profile: %s (order: %s, selected: %v)",
		normalizeHTTPProfile(config.HTTPProfile), config.AgentOrder, config.SelectedAgents))
}
