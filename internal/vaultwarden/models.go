package vaultwarden

// Cipher type constants matching Bitwarden/Vaultwarden API.
const (
	CipherTypeLogin      = 1
	CipherTypeSecureNote = 2
	CipherTypeCard       = 3
	CipherTypeIdentity   = 4
	CipherTypeSSHKey     = 5
)

// DecryptedCipher is the plaintext representation returned to MCP callers.
type DecryptedCipher struct {
	ID             string           `json:"id"`
	OrganizationID string           `json:"organization_id,omitempty"`
	FolderID       string           `json:"folder_id,omitempty"`
	CollectionIDs  []string         `json:"collection_ids,omitempty"`
	Type           int              `json:"type"`
	TypeName       string           `json:"type_name"`
	Name           string           `json:"name"`
	Notes          string           `json:"notes,omitempty"`
	Favorite       bool             `json:"favorite"`
	Login          *LoginData       `json:"login,omitempty"`
	Card           *CardData        `json:"card,omitempty"`
	Identity       *IdentityData    `json:"identity,omitempty"`
	SecureNote     *SecureNoteData  `json:"secure_note,omitempty"`
	SSHKey          *SSHKeyData            `json:"ssh_key,omitempty"`
	Fields          []FieldData            `json:"fields,omitempty"`
	PasswordHistory []PasswordHistoryEntry `json:"password_history,omitempty"`
	CreationDate    string                 `json:"creation_date,omitempty"`
	RevisionDate   string           `json:"revision_date,omitempty"`
	DeletedDate    string           `json:"deleted_date,omitempty"`
}

// CipherSummary omits secret values for safe listing and search results.
type CipherSummary struct {
	ID             string   `json:"id"`
	OrganizationID string   `json:"organization_id,omitempty"`
	FolderID       string   `json:"folder_id,omitempty"`
	CollectionIDs  []string `json:"collection_ids,omitempty"`
	Type           int      `json:"type"`
	TypeName       string   `json:"type_name"`
	Name           string   `json:"name"`
	Username       string   `json:"username,omitempty"`
	URIs           []string `json:"uris,omitempty"`
	Favorite       bool     `json:"favorite"`
	HasTOTP        bool     `json:"has_totp,omitempty"`
	DeletedDate    string   `json:"deleted_date,omitempty"`
	RevisionDate   string   `json:"revision_date,omitempty"`
}

type LoginData struct {
	Username string    `json:"username,omitempty"`
	Password string    `json:"password,omitempty"`
	TOTP     string    `json:"totp,omitempty"`
	URIs     []URIData `json:"uris,omitempty"`
}

type URIData struct {
	URI   string `json:"uri"`
	Match *int   `json:"match,omitempty"`
}

type SecureNoteData struct {
	Type int `json:"type"`
}

type CardData struct {
	CardholderName string `json:"cardholder_name,omitempty"`
	Brand          string `json:"brand,omitempty"`
	Number         string `json:"number,omitempty"`
	ExpMonth       string `json:"exp_month,omitempty"`
	ExpYear        string `json:"exp_year,omitempty"`
	Code           string `json:"code,omitempty"`
}

type IdentityData struct {
	Title          string `json:"title,omitempty"`
	FirstName      string `json:"first_name,omitempty"`
	MiddleName     string `json:"middle_name,omitempty"`
	LastName       string `json:"last_name,omitempty"`
	Username       string `json:"username,omitempty"`
	Company        string `json:"company,omitempty"`
	SSN            string `json:"ssn,omitempty"`
	PassportNumber string `json:"passport_number,omitempty"`
	LicenseNumber  string `json:"license_number,omitempty"`
	Email          string `json:"email,omitempty"`
	Phone          string `json:"phone,omitempty"`
	Address1       string `json:"address1,omitempty"`
	Address2       string `json:"address2,omitempty"`
	Address3       string `json:"address3,omitempty"`
	City           string `json:"city,omitempty"`
	State          string `json:"state,omitempty"`
	PostalCode     string `json:"postal_code,omitempty"`
	Country        string `json:"country,omitempty"`
}

type SSHKeyData struct {
	PrivateKey     string `json:"private_key,omitempty"`
	PublicKey      string `json:"public_key,omitempty"`
	KeyFingerprint string `json:"key_fingerprint,omitempty"`
}

type FieldData struct {
	Name  string `json:"name"`
	Value string `json:"value"`
	Type  int    `json:"type"`
}

type PasswordHistoryEntry struct {
	LastUsedDate string `json:"last_used_date"`
	Password     string `json:"password"`
}

type DecryptedFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type DecryptedCollection struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organization_id"`
	Name           string `json:"name"`
	ReadOnly       bool   `json:"read_only"`
	HidePasswords  bool   `json:"hide_passwords"`
}

type OrganizationInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Type    int    `json:"type"`
	Status  int    `json:"status"`
}

type DecryptedSend struct {
	ID             string `json:"id"`
	Type           int    `json:"type"`
	Name           string `json:"name"`
	Text           string `json:"text,omitempty"`
	Notes          string `json:"notes,omitempty"`
	MaxAccessCount *int   `json:"max_access_count,omitempty"`
	AccessCount    int    `json:"access_count"`
	Disabled       bool   `json:"disabled"`
	ExpirationDate string `json:"expiration_date,omitempty"`
	DeletionDate   string `json:"deletion_date,omitempty"`
}

type VaultStatus struct {
	BaseURL           string `json:"base_url"`
	UserEmail         string `json:"user_email"`
	UserID            string `json:"user_id"`
	CipherCount       int    `json:"cipher_count"`
	FolderCount       int    `json:"folder_count"`
	OrganizationCount int    `json:"organization_count"`
	CollectionCount   int    `json:"collection_count"`
	SendCount         int    `json:"send_count"`
	LastSyncedAt      string `json:"last_synced_at,omitempty"`
}

// Raw API models used for Vaultwarden JSON serialization.
type apiSyncResponse struct {
	Profile     apiProfile        `json:"Profile"`
	Folders     []apiFolder       `json:"Folders"`
	Collections []apiCollection   `json:"Collections"`
	Ciphers     []apiCipher       `json:"Ciphers"`
	Sends       []apiSend         `json:"Sends"`
}

type apiProfile struct {
	ID            string            `json:"Id"`
	Email         string            `json:"Email"`
	Key           string            `json:"Key"`
	PrivateKey    string            `json:"PrivateKey"`
	Organizations []apiOrganization `json:"Organizations"`
}

type apiOrganization struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Key     string `json:"Key"`
	Enabled bool   `json:"Enabled"`
	Type    int    `json:"Type"`
	Status  int    `json:"Status"`
}

type apiFolder struct {
	ID   string `json:"Id"`
	Name string `json:"Name"`
}

type apiCollection struct {
	ID             string `json:"Id"`
	OrganizationID string `json:"OrganizationId"`
	Name           string `json:"Name"`
	ReadOnly       bool   `json:"ReadOnly"`
	HidePasswords  bool   `json:"HidePasswords"`
}

type apiCipher struct {
	ID             string          `json:"Id,omitempty"`
	OrganizationID *string         `json:"OrganizationId,omitempty"`
	FolderID       *string         `json:"FolderId,omitempty"`
	CollectionIDs  []string        `json:"CollectionIds,omitempty"`
	Type           int             `json:"Type"`
	Name           string          `json:"Name"`
	Notes          *string         `json:"Notes,omitempty"`
	Key            *string         `json:"Key,omitempty"`
	Favorite       bool            `json:"Favorite"`
	Reprompt       int             `json:"Reprompt"`
	Login          *apiLogin       `json:"Login,omitempty"`
	SecureNote     *apiSecureNote  `json:"SecureNote,omitempty"`
	Card           *apiCard        `json:"Card,omitempty"`
	Identity       *apiIdentity    `json:"Identity,omitempty"`
	SSHKey          *apiSSHKey           `json:"SshKey,omitempty"`
	Fields          []apiField           `json:"Fields,omitempty"`
	PasswordHistory []apiPasswordHistory `json:"PasswordHistory,omitempty"`
	CreationDate    string               `json:"CreationDate,omitempty"`
	RevisionDate   string          `json:"RevisionDate,omitempty"`
	DeletedDate    *string         `json:"DeletedDate,omitempty"`
}

type apiLogin struct {
	Username *string  `json:"Username,omitempty"`
	Password *string  `json:"Password,omitempty"`
	Totp     *string  `json:"Totp,omitempty"`
	Uris     []apiURI `json:"Uris,omitempty"`
}

type apiURI struct {
	Uri   string `json:"Uri"`
	Match *int   `json:"Match,omitempty"`
}

type apiSecureNote struct {
	Type int `json:"Type"`
}

type apiCard struct {
	CardholderName *string `json:"CardholderName,omitempty"`
	Brand          *string `json:"Brand,omitempty"`
	Number         *string `json:"Number,omitempty"`
	ExpMonth       *string `json:"ExpMonth,omitempty"`
	ExpYear        *string `json:"ExpYear,omitempty"`
	Code           *string `json:"Code,omitempty"`
}

type apiIdentity struct {
	Title          *string `json:"Title,omitempty"`
	FirstName      *string `json:"FirstName,omitempty"`
	MiddleName     *string `json:"MiddleName,omitempty"`
	LastName       *string `json:"LastName,omitempty"`
	Username       *string `json:"Username,omitempty"`
	Company        *string `json:"Company,omitempty"`
	SSN            *string `json:"SSN,omitempty"`
	PassportNumber *string `json:"PassportNumber,omitempty"`
	LicenseNumber  *string `json:"LicenseNumber,omitempty"`
	Email          *string `json:"Email,omitempty"`
	Phone          *string `json:"Phone,omitempty"`
	Address1       *string `json:"Address1,omitempty"`
	Address2       *string `json:"Address2,omitempty"`
	Address3       *string `json:"Address3,omitempty"`
	City           *string `json:"City,omitempty"`
	State          *string `json:"State,omitempty"`
	PostalCode     *string `json:"PostalCode,omitempty"`
	Country        *string `json:"Country,omitempty"`
}

type apiSSHKey struct {
	PrivateKey     *string `json:"PrivateKey,omitempty"`
	PublicKey      *string `json:"PublicKey,omitempty"`
	KeyFingerprint *string `json:"KeyFingerprint,omitempty"`
}

type apiField struct {
	Name  *string `json:"Name,omitempty"`
	Value *string `json:"Value,omitempty"`
	Type  int     `json:"Type"`
}

type apiPasswordHistory struct {
	LastUsedDate string `json:"LastUsedDate"`
	Password     string `json:"Password"`
}

type apiSend struct {
	ID             string       `json:"Id,omitempty"`
	Type           int          `json:"Type"`
	Key            string       `json:"Key"`
	Name           string       `json:"Name"`
	Notes          *string      `json:"Notes,omitempty"`
	Text           *apiSendText `json:"Text,omitempty"`
	MaxAccessCount *int         `json:"MaxAccessCount,omitempty"`
	AccessCount    int          `json:"AccessCount,omitempty"`
	Disabled       bool         `json:"Disabled"`
	ExpirationDate *string      `json:"ExpirationDate,omitempty"`
	DeletionDate   string       `json:"DeletionDate"`
}

type apiSendText struct {
	Text   *string `json:"Text,omitempty"`
	Hidden bool    `json:"Hidden"`
}

func cipherTypeName(t int) string {
	switch t {
	case CipherTypeLogin:
		return "login"
	case CipherTypeSecureNote:
		return "secure_note"
	case CipherTypeCard:
		return "card"
	case CipherTypeIdentity:
		return "identity"
	case CipherTypeSSHKey:
		return "ssh_key"
	default:
		return "unknown"
	}
}
