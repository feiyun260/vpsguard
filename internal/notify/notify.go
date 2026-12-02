package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"vpsguard/internal/config"
	"vpsguard/internal/model"
)

func Client() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func Key(event model.Event) string {
	if event.Rule == "WEBSHELL_DROP" || event.Rule == "SSH_KEY_ADDED" {
		// File and local key events have no source IP; distinct findings remain visible.
		return event.Rule + "|" + event.Message
	}
	return event.Rule + "|" + event.TargetIP
}

func Filter(events []model.Event, last map[string]time.Time, cooldown time.Duration, now time.Time) []model.Event {
	for key, at := range last {
		if !at.Add(cooldown).After(now) {
			delete(last, key)
		}
	}
	var selected []model.Event
	for _, event := range events {
		key := Key(event)
		if _, suppressed := last[key]; suppressed {
			continue
		}
		if len(last) >= 4096 {
			break
		}
		last[key] = now
		selected = append(selected, event)
	}
	return selected
}

func Send(ctx context.Context, channels []config.Channel, events []model.Event, at time.Time) error {
	if len(events) == 0 {
		return nil
	}
	client := Client()
	results := make([]error, len(channels))
	var pending sync.WaitGroup
	for i, channel := range channels {
		pending.Add(1)
		go func(idx int, ch config.Channel) {
			defer pending.Done()
			if err := send(ctx, client, ch, events, at); err != nil {
				results[idx] = fmt.Errorf("notification %d (%s): %w", idx+1, ch.Type, err)
			}
		}(i, channel)
	}
	pending.Wait()
	return errors.Join(results...)
}

func summary(events []model.Event) string {
	var message strings.Builder
	fmt.Fprintf(&message, "VPSGuard · %d event(s)\n", len(events))
	for _, event := range events {
		line := fmt.Sprintf("[%s] %s %s %s %s\n", event.Severity, event.Rule, event.NodeID, event.TargetIP, event.Message)
		if message.Len()+len(line) > 3300 {
			message.WriteString("Additional events available in VPSGuard status.")
			break
		}
		message.WriteString(line)
	}
	return message.String()
}

func send(ctx context.Context, client *http.Client, ch config.Channel, events []model.Event, at time.Time) error {
	endpoint := ch.URL
	text := summary(events)
	contentType := "application/json"
	var payload any
	var body []byte
	textPayload := map[string]string{"text": text}
	switch ch.Type {
	case "feishu":
		payload := map[string]any{"msg_type": "text", "content": textPayload}
		if ch.Secret != "" {
			timestamp := strconv.FormatInt(at.Unix(), 10)
			hash := hmac.New(sha256.New, []byte(timestamp+"\n"+ch.Secret))
			payload["timestamp"] = timestamp
			payload["sign"] = base64.StdEncoding.EncodeToString(hash.Sum(nil))
		}
		body, _ = json.Marshal(payload)
	case "telegram":
		endpoint = "https://api.telegram.org/bot" + ch.Token + "/sendMessage"
		payload = map[string]string{"chat_id": ch.ChatID, "text": text}
	case "sms":
		compact := strings.Join(strings.Fields(text), " ")
		endpoint = strings.ReplaceAll(endpoint, "{{message}}", url.QueryEscape(compact))
		content := compact
		switch ch.Format {
		case "form":
			contentType, content = "application/x-www-form-urlencoded", url.QueryEscape(content)
		case "raw":
			contentType = "text/plain; charset=utf-8"
		default:
			encoded, _ := json.Marshal(content)
			content = string(encoded[1 : len(encoded)-1])
		}
		body = []byte(strings.ReplaceAll(ch.Body, "{{message}}", content))
		if ch.Body == "" {
			switch ch.Format {
			case "form":
				body = []byte("message=" + content)
			case "raw":
				body = []byte(compact)
			default:
				payload = map[string]string{"message": compact}
			}
		}
	case "webhook":
		switch ch.Format {
		case "dingtalk":
			payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": text}}
		case "wecom":
			payload = map[string]any{"msgtype": "text", "text": map[string]string{"content": truncate(text, 2000)}}
		case "slack":
			payload = textPayload
		default:
			payload = map[string]any{"text": text, "events": events}
		}
	default:
		return errors.New("unknown notification channel")
	}
	if body == nil || ch.Type == "sms" && payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = encoded
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("cannot construct notification request")
	}
	request.Header.Set("Content-Type", contentType)
	for key, value := range ch.Headers {
		request.Header.Set(key, strings.ReplaceAll(value, "{{message}}", strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, text)))
	}
	response, err := client.Do(request)
	if err != nil {
		// HTTP client errors may include credential-bearing endpoints.
		return errors.New("notification transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("unexpected HTTP status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil {
		return errors.New("cannot read notification response")
	}
	if ch.Type == "telegram" || ch.Type == "feishu" || ch.Format == "dingtalk" || ch.Format == "wecom" {
		var reply struct {
			OK         bool `json:"ok"`
			Code       *int `json:"code"`
			StatusCode *int `json:"StatusCode"`
			ErrCode    *int `json:"errcode"`
		}
		if len(data) > 8192 || json.Unmarshal(data, &reply) != nil {
			return errors.New("notification provider returned an invalid response")
		}
		accepted := false
		switch ch.Type {
		case "telegram":
			accepted = reply.OK
		case "feishu":
			accepted = reply.Code != nil && *reply.Code == 0 || reply.StatusCode != nil && *reply.StatusCode == 0
		default:
			accepted = reply.ErrCode != nil && *reply.ErrCode == 0
		}
		if !accepted {
			return errors.New("notification provider rejected the message")
		}
	}
	return nil
}

func truncate(text string, maximum int) string {
	if len(text) <= maximum {
		return text
	}
	for index := range text {
		if index > maximum-4 {
			return text[:index] + "…"
		}
	}
	return text
}
