package billing

type RSA struct {
	AccountID string
	RateCents int
}

func NewRSA(id string) RSA {
	return RSA{AccountID: id, RateCents: 1900}
}

func FormatDescription(des string) string {
	return "destination: " + des
}
