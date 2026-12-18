package config

import "testing"

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid stdio api key",
			cfg: Config{
				BaseURL:        "https://vault.example.com",
				ClientID:       "user.abc",
				ClientSecret:   "secret",
				MasterPassword: "master-password",
				Transport:      "stdio",
				RequestTimeout: 30,
			},
			wantErr: false,
		},
		{
			name: "http without bearer token fails closed",
			cfg: Config{
				BaseURL:        "https://vault.example.com",
				ClientID:       "user.abc",
				ClientSecret:   "secret",
				MasterPassword: "master-password",
				Transport:      "http",
				RequestTimeout: 30,
			},
			wantErr: true,
		},
		{
			name: "http with bearer token succeeds",
			cfg: Config{
				BaseURL:         "https://vault.example.com",
				Email:           "alice@example.com",
				Password:        "pw",
				MasterPassword:  "pw",
				Transport:       "http",
				HTTPBearerToken: "token-123",
				RequestTimeout:  30,
			},
			wantErr: false,
		},
		{
			name: "missing auth fails",
			cfg: Config{
				BaseURL:        "https://vault.example.com",
				Transport:      "stdio",
				RequestTimeout: 30,
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr = %v", err, tc.wantErr)
			}
		})
	}
}
