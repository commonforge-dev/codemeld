package provider

import "net/http"

func NewTestChatGPTClient(baseURL string, httpClient *http.Client) Client {
	return &chatGPTClient{accessToken: "t", accountID: "a", baseURL: baseURL, httpClient: pinRedirects(httpClient)}
}
