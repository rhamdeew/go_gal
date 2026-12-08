package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/mux"
	"github.com/gorilla/sessions"
	"github.com/nfnt/resize"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/crypto/argon2"
	"golang.org/x/image/webp"
)

const (
	fileFormatV2Magic = byte(0x02) // version byte for new file format
	fileNameV2Magic   = byte(0x02) // version byte for new filename format
	fileV1Overhead    = int64(56)  // v1: 16 IV + 8 MAC_size + 32 MAC
	fileV2Overhead    = int64(49)  // v2: 1 version + 16 IV + 32 HMAC

	// maxFileNameBytes is the longest plaintext filename (in bytes) whose v2
	// encrypted form fits the 255-byte filesystem limit:
	// hex(1 version + 12 nonce + name + 16 GCM tag) + ".enc" <= 255
	maxFileNameBytes = (255-len(".enc"))/2 - 1 - 12 - 16 // 96
)

// Login rate limiter
var (
	loginMu     sync.Mutex
	loginCounts = make(map[string]loginAttemptState)
)

type loginAttemptState struct {
	count       int
	resetAt     time.Time
	lockedUntil time.Time
}

// Global variables
var (
	execDir = func() string {
		execPath, err := os.Executable()
		if err != nil {
			return "."
		}
		return filepath.Dir(execPath)
	}()
	templates     *template.Template
	store         *sessions.CookieStore
	saltBytes     []byte
	galleryDir    = filepath.Join(execDir, "gallery")
	thumbnailsDir = filepath.Join(execDir, "thumbnails")
	encryptedExt  = ".enc"
)

func isVersionFlag() bool {
	for _, arg := range os.Args {
		if arg == "--version" || arg == "-version" {
			return true
		}
	}
	return false
}

// newSessionStore builds a cookie store that both signs and encrypts session
// cookies. The session holds the AES key for the gallery, so a signed-only
// cookie would expose that key to anyone who can read the cookie.
// Separate signing and encryption keys are derived from sessionKey.
func newSessionStore(sessionKey string) *sessions.CookieStore {
	derive := func(label string) []byte {
		h := hmac.New(sha256.New, []byte(sessionKey))
		h.Write([]byte(label))
		return h.Sum(nil) // 32 bytes
	}
	authKey := derive("go_gal session auth")
	encKey := derive("go_gal session encryption") // AES-256
	return sessions.NewCookieStore(authKey, encKey)
}

func initializeApp() {
	sessionKey := os.Getenv("GO_GAL_SESSION_KEY")
	if sessionKey == "" {
		log.Println("Warning: GO_GAL_SESSION_KEY is not set; using a random session key. Sessions will not survive a restart.")
		random := make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, random); err != nil {
			log.Fatalf("Failed to generate session key: %v", err)
		}
		sessionKey = hex.EncodeToString(random)
	}
	store = newSessionStore(sessionKey)

	salt := os.Getenv("GO_GAL_SALT")
	if salt == "" {
		log.Println("Warning: Using default salt. For production, set GO_GAL_SALT environment variable.")
		salt = "gallery-salt"
	}
	saltBytes = []byte(salt)

	templatesPath := filepath.Join(execDir, "templates", "*.html")
	var err error
	templates, err = template.ParseGlob(templatesPath)
	if err != nil {
		if strings.Contains(execDir, "go-build") || strings.Contains(execDir, "test") {
			log.Println("Running in test environment, using mock templates")
			templates = template.Must(template.New("login.html").Parse(`<html><body>Login Form {{if .Error}}{{.Error}}{{end}}</body></html>`))
			template.Must(templates.New("gallery.html").Parse(`<html><body>Gallery {{if .Error}}{{.Error}}{{end}}</body></html>`))
		} else {
			log.Fatalf("Failed to parse templates from %s: %v", templatesPath, err)
		}
	}

	sslEnabled := os.Getenv("GO_GAL_SSL_ENABLED") == "true"
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   15 * 60,
		HttpOnly: true,
		Secure:   sslEnabled,
		SameSite: http.SameSiteLaxMode,
	}
}

func init() {
	if isVersionFlag() {
		return
	}
	initializeApp()
}

// GalleryItem represents a file or folder in the gallery
type GalleryItem struct {
	Name    string
	IsDir   bool
	Path    string
	EncPath string // Encrypted path name (for display)
}

// PageData contains data for template rendering
type PageData struct {
	CurrentPath    string
	Items          []GalleryItem
	Error          string
	Breadcrumbs    []Breadcrumb
	MaxUploadBytes int64
}

// Breadcrumb represents a path segment in the navigation
type Breadcrumb struct {
	Name string // Decrypted display name
	Path string // Encrypted path for URL
}

// buildBreadcrumbs creates a breadcrumb trail with decrypted directory names
func buildBreadcrumbs(currentPath string, passwordHash string) []Breadcrumb {
	breadcrumbs := []Breadcrumb{
		{Name: "Home", Path: "/"},
	}

	if currentPath == "" || currentPath == "/" {
		return breadcrumbs
	}

	// Split path into segments
	segments := strings.Split(strings.Trim(currentPath, "/"), "/")
	cumulativePath := ""

	for _, segment := range segments {
		if segment == "" {
			continue
		}

		// Build cumulative path for URL
		if cumulativePath == "" {
			cumulativePath = segment
		} else {
			cumulativePath = cumulativePath + "/" + segment
		}

		// Try to decrypt the segment name
		// Remove .enc extension if present
		encSegment := segment
		if strings.HasSuffix(encSegment, encryptedExt) {
			encSegment = strings.TrimSuffix(encSegment, encryptedExt)
		}

		decryptedName, err := decryptFileName(encSegment, passwordHash)
		if err != nil {
			// If decryption fails, use the encrypted name (truncated for display)
			displayName := encSegment
			if len(displayName) > 20 {
				displayName = displayName[:17] + "..."
			}
			decryptedName = displayName
		}

		breadcrumbs = append(breadcrumbs, Breadcrumb{
			Name: decryptedName,
			Path: "/" + cumulativePath,
		})
	}

	return breadcrumbs
}

// maxUploadBytes is the largest single upload accepted; set by --max-upload-mb
var maxUploadBytes int64 = 2048 << 20

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	port := flag.String("port", "8080", "Port to listen on")
	host := flag.String("host", "localhost", "Host IP address to bind to")
	enableSSL := flag.Bool("ssl", false, "Enable HTTPS with self-signed certificates")
	certFile := flag.String("cert", "cert.pem", "Path to SSL certificate file")
	keyFile := flag.String("key", "key.pem", "Path to SSL key file")
	enableACME := flag.Bool("acme", false, "Enable automatic HTTPS via Let's Encrypt")
	acmeEmail := flag.String("acme-email", "", "Email address for Let's Encrypt notifications")
	acmeDomain := flag.String("acme-domain", "", "Domain name for Let's Encrypt certificate")
	acmeCacheDir := flag.String("acme-cache", "acme-cache", "Directory to cache Let's Encrypt certificates")
	migrate := flag.Bool("migrate", false, "Migrate gallery files from v1 to v2 encryption format")
	showVersion := flag.Bool("version", false, "Show version information")
	maxUploadMB := flag.Int64("max-upload-mb", 2048, "Maximum size of a single uploaded file in megabytes")
	flag.Parse()

	if *maxUploadMB <= 0 {
		log.Fatalf("--max-upload-mb must be positive, got %d", *maxUploadMB)
	}
	maxUploadBytes = *maxUploadMB << 20

	if *showVersion {
		fmt.Printf("go_gal %s (commit: %s, built: %s)\n", version, commit, date)
		os.Exit(0)
	}

	if *migrate {
		reader := bufio.NewReader(os.Stdin)
		fmt.Print("Enter gallery password: ")
		password, _ := reader.ReadString('\n')
		password = strings.TrimRight(password, "\r\n")
		if password == "" {
			log.Fatal("Password cannot be empty")
		}
		fmt.Println("Starting migration...")
		if err := runMigration(password); err != nil {
			log.Fatalf("Migration failed: %v", err)
		}
		os.Exit(0)
	}

	// Set SSL environment variable based on command-line flag
	if *enableSSL || *enableACME {
		if err := os.Setenv("GO_GAL_SSL_ENABLED", "true"); err != nil {
			log.Printf("Warning: Failed to set GO_GAL_SSL_ENABLED environment variable: %v", err)
		}
	}

	// Create gallery directory if it doesn't exist
	if _, err := os.Stat(galleryDir); os.IsNotExist(err) {
		err = os.MkdirAll(galleryDir, 0750)
		if err != nil {
			log.Fatalf("Failed to create gallery directory: %v", err)
		}
		log.Printf("Created gallery directory at: %s", galleryDir)
	}

	// Create thumbnails directory if it doesn't exist
	if _, err := os.Stat(thumbnailsDir); os.IsNotExist(err) {
		err = os.MkdirAll(thumbnailsDir, 0750)
		if err != nil {
			log.Fatalf("Failed to create thumbnails directory: %v", err)
		}
		log.Printf("Created thumbnails directory at: %s", thumbnailsDir)
	}

	r := mux.NewRouter()

	// Define routes
	r.HandleFunc("/", indexHandler)
	r.HandleFunc("/login", loginHandler).Methods("POST")
	r.HandleFunc("/gallery/{path:.*}", galleryHandler)
	r.HandleFunc("/upload", uploadHandler).Methods("POST")
	r.HandleFunc("/createdir", createDirHandler).Methods("POST")
	r.HandleFunc("/delete", deleteHandler).Methods("POST")
	r.HandleFunc("/rename", renameHandler).Methods("POST")
	r.HandleFunc("/move", moveHandler).Methods("POST")
	r.HandleFunc("/api/directories", getDirectoriesHandler).Methods("GET")
	r.HandleFunc("/view/{path:.*}", viewHandler)
	r.HandleFunc("/thumbnail/{path:.*}", thumbnailHandler)
	r.HandleFunc("/logout", logoutHandler)

	// Serve favicon and manifest from root paths (browser defaults)
	r.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, filepath.Join(execDir, "static", "images", "favicon.ico"))
	})
	r.HandleFunc("/site.webmanifest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/manifest+json")
		http.ServeFile(w, r, filepath.Join(execDir, "static", "images", "site.webmanifest"))
	})

	// Set up static file server for CSS, JS
	r.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.Dir(filepath.Join(execDir, "static")))))

	// Construct server address from flags
	serverAddr := fmt.Sprintf("%s:%s", *host, *port)

	// Start the server
	if *enableACME {
		if *acmeDomain == "" {
			log.Fatal("--acme-domain is required when using Let's Encrypt")
		}

		// Create ACME cache directory
		if err := os.MkdirAll(*acmeCacheDir, 0700); err != nil {
			log.Fatalf("Failed to create ACME cache directory: %v", err)
		}

		m := &autocert.Manager{
			Cache:      autocert.DirCache(*acmeCacheDir),
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(*acmeDomain),
			Email:      *acmeEmail,
		}

		// HTTP server on port 80 for ACME HTTP-01 challenge and redirect
		httpServer := &http.Server{
			Addr:              ":80",
			Handler:           m.HTTPHandler(nil),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			log.Println("Starting HTTP server on :80 for Let's Encrypt challenge")
			if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				log.Printf("HTTP challenge server error: %v", err)
			}
		}()

		tlsConfig := m.TLSConfig()
		tlsConfig.MinVersion = tls.VersionTLS12

		server := &http.Server{
			Addr:              ":443",
			Handler:           securityHeaders(r),
			TLSConfig:         tlsConfig,
			ReadTimeout:       30 * time.Minute,
			WriteTimeout:      30 * time.Minute,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}

		fmt.Printf("Server started with HTTPS (Let's Encrypt) at https://%s\n", *acmeDomain)
		log.Fatal(server.ListenAndServeTLS("", ""))
	} else if *enableSSL {
		// Check if certificate files exist, if not generate them
		_, err1 := os.Stat(*certFile)
		_, err2 := os.Stat(*keyFile)

		if os.IsNotExist(err1) || os.IsNotExist(err2) {
			log.Println("SSL certificates not found, generating self-signed certificates...")
			err := generateSelfSignedCert(*certFile, *keyFile)
			if err != nil {
				log.Fatalf("Failed to generate SSL certificates: %v", err)
			}
			log.Printf("Generated self-signed certificates at %s and %s", *certFile, *keyFile)
		}

		// Configure TLS
		tlsConfig := &tls.Config{
			MinVersion: tls.VersionTLS12,
		}

		server := &http.Server{
			Addr:              serverAddr,
			Handler:           securityHeaders(r),
			TLSConfig:         tlsConfig,
			ReadTimeout:       30 * time.Minute, // Allow enough time for large file uploads
			WriteTimeout:      30 * time.Minute, // Allow enough time for large file downloads
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}

		fmt.Printf("Server started with HTTPS at https://%s:%s\n", *host, *port)
		log.Fatal(server.ListenAndServeTLS(*certFile, *keyFile))
	} else {
		fmt.Printf("Server started at http://%s:%s\n", *host, *port)
		server := &http.Server{
			Addr:              serverAddr,
			Handler:           securityHeaders(r),
			ReadTimeout:       30 * time.Minute, // Allow enough time for large file uploads
			WriteTimeout:      30 * time.Minute, // Allow enough time for large file downloads
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		log.Fatal(server.ListenAndServe())
	}
}

// generateSelfSignedCert generates a self-signed certificate and key
func generateSelfSignedCert(certPath, keyPath string) error {
	// Generate private key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}

	// Set certificate properties
	notBefore := time.Now()
	notAfter := notBefore.Add(365 * 24 * time.Hour) // Valid for 1 year

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return err
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"Go Crypto Gallery"},
			CommonName:   "localhost",
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}

	// Add IP address to the certificate
	template.IPAddresses = append(template.IPAddresses, net.ParseIP("127.0.0.1"))

	// Create certificate
	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return err
	}

	// Write certificate to file
	certOut, err := os.Create(certPath)
	if err != nil {
		return err
	}
	defer certOut.Close()

	err = pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	if err != nil {
		return err
	}

	// Write private key to file
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer keyOut.Close()

	err = pem.Encode(keyOut, &pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	if err != nil {
		return err
	}

	return nil
}

// isImageFile checks if a file is an image based on its extension
func isImageFile(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp":
		return true
	}
	return false
}

// isVideoFile checks if a file is a video based on its extension
func isVideoFile(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".mp4", ".mov", ".avi", ".mkv", ".webm", ".3gp", ".flv", ".wmv", ".m4v":
		return true
	}
	return false
}

// generateImageThumbnail creates a thumbnail from an image
func generateImageThumbnail(imageData []byte, filename string) ([]byte, error) {
	// Decode the image
	var img image.Image
	var err error

	ext := strings.ToLower(filepath.Ext(filename))
	reader := strings.NewReader(string(imageData))

	switch ext {
	case ".jpg", ".jpeg":
		img, err = jpeg.Decode(reader)
	case ".png":
		img, err = png.Decode(reader)
	case ".gif":
		img, err = gif.Decode(reader)
	case ".webp":
		img, err = webp.Decode(reader)
	default:
		return nil, fmt.Errorf("unsupported image format: %s", ext)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to decode image: %v", err)
	}

	// Resize the image to thumbnail size (200x200 max, maintaining aspect ratio)
	thumbnail := resize.Thumbnail(200, 200, img, resize.Lanczos3)

	// Encode as JPEG for consistent thumbnail format
	var buf bytes.Buffer
	err = jpeg.Encode(&buf, thumbnail, &jpeg.Options{Quality: 85})
	if err != nil {
		return nil, fmt.Errorf("failed to encode thumbnail: %v", err)
	}

	return buf.Bytes(), nil
}

// generateVideoThumbnail creates a thumbnail from a video using ffmpeg
func generateVideoThumbnail(videoPath, outputPath string) error {
	// Check if ffmpeg is available
	_, err := exec.LookPath("ffmpeg")
	if err != nil {
		return fmt.Errorf("ffmpeg not found in PATH, cannot generate video thumbnails")
	}

	// Try a frame at 1 second first; fall back to the first frame for very short clips
	var lastErr error
	for _, offset := range []string{"00:00:01.000", "00:00:00.000"} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "ffmpeg",
			"-v", "error",
			"-ss", offset, // Seek before input: fast, does not decode the whole stream
			"-i", videoPath,
			"-vframes", "1",
			"-vf", "scale=200:200:force_original_aspect_ratio=decrease,pad=200:200:(ow-iw)/2:(oh-ih)/2",
			"-y", // Overwrite output file
			outputPath)
		output, err := cmd.CombinedOutput()
		cancel()

		if err != nil {
			lastErr = fmt.Errorf("ffmpeg failed: %v: %s", err, strings.TrimSpace(string(output)))
			continue
		}
		if info, statErr := os.Stat(outputPath); statErr == nil && info.Size() > 0 {
			return nil
		}
		lastErr = fmt.Errorf("ffmpeg produced no frame at %s", offset)
	}

	return lastErr
}

// generateVideoThumbnailFromReader streams video data to a private temp file
// and extracts a thumbnail with ffmpeg, without holding the video in memory
func generateVideoThumbnailFromReader(r io.Reader, filename string) ([]byte, error) {
	tempDir, err := os.MkdirTemp("", "go_gal_thumb_*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %v", err)
	}
	defer os.RemoveAll(tempDir)

	tempVideoPath := filepath.Join(tempDir, "video"+filepath.Ext(filename))
	tempThumbnailPath := filepath.Join(tempDir, "thumbnail.jpg")

	videoFile, err := os.Create(tempVideoPath)
	if err != nil {
		return nil, fmt.Errorf("failed to create temp video file: %v", err)
	}
	if _, err := io.Copy(videoFile, r); err != nil {
		videoFile.Close()
		return nil, fmt.Errorf("failed to write temp video file: %v", err)
	}
	if err := videoFile.Close(); err != nil {
		return nil, fmt.Errorf("failed to write temp video file: %v", err)
	}

	if err := generateVideoThumbnail(tempVideoPath, tempThumbnailPath); err != nil {
		return nil, fmt.Errorf("failed to generate video thumbnail: %v", err)
	}

	thumbnailData, err := os.ReadFile(tempThumbnailPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read generated thumbnail: %v", err)
	}
	return thumbnailData, nil
}

// createThumbnail generates and saves an encrypted thumbnail
func createThumbnail(originalData []byte, filename string, passwordHash string) ([]byte, error) {
	var thumbnailData []byte
	var err error

	if isImageFile(filename) {
		thumbnailData, err = generateImageThumbnail(originalData, filename)
		if err != nil {
			return nil, fmt.Errorf("failed to generate image thumbnail: %v", err)
		}
	} else if isVideoFile(filename) {
		thumbnailData, err = generateVideoThumbnailFromReader(bytes.NewReader(originalData), filename)
		if err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("unsupported file type for thumbnail generation")
	}

	return thumbnailData, nil
}

// generatePlaceholderImage creates a simple placeholder image for videos
func generatePlaceholderImage(filename string) []byte {
	// Create a simple colored rectangle as placeholder
	img := image.NewRGBA(image.Rect(0, 0, 200, 200))

	// Set background color based on file type
	isVideo := isVideoFile(filename)
	var bgR, bgG, bgB uint8

	if isVideo {
		// Blue gradient for videos
		bgR, bgG, bgB = 102, 126, 234
	} else {
		// Gray for images or unknown
		bgR, bgG, bgB = 240, 240, 240
	}

	// Fill background
	for y := 0; y < 200; y++ {
		for x := 0; x < 200; x++ {
			img.Set(x, y, color.RGBA{bgR, bgG, bgB, 255})
		}
	}

	// Create a gradient effect
	for y := 0; y < 200; y++ {
		for x := 0; x < 200; x++ {
			factor := float64(y) / 200.0 * 0.3 // 30% gradient
			newR := uint8(float64(bgR) * (1.0 - factor))
			newG := uint8(float64(bgG) * (1.0 - factor))
			newB := uint8(float64(bgB) * (1.0 - factor))
			img.Set(x, y, color.RGBA{newR, newG, newB, 255})
		}
	}

	// Add a simple border
	borderColor := color.RGBA{uint8(float64(bgR) * 0.7), uint8(float64(bgG) * 0.7), uint8(float64(bgB) * 0.7), 255}

	// Top and bottom borders
	for x := 0; x < 200; x++ {
		img.Set(x, 0, borderColor)
		img.Set(x, 1, borderColor)
		img.Set(x, 198, borderColor)
		img.Set(x, 199, borderColor)
	}

	// Left and right borders
	for y := 0; y < 200; y++ {
		img.Set(0, y, borderColor)
		img.Set(1, y, borderColor)
		img.Set(198, y, borderColor)
		img.Set(199, y, borderColor)
	}

	// Encode as JPEG
	var buf bytes.Buffer
	err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85})
	if err != nil {
		log.Printf("Error encoding placeholder image: %v", err)
		// Return a minimal JPEG if encoding fails
		return []byte{}
	}

	return buf.Bytes()
}

// indexHandler shows the login page or redirects to gallery if already logged in
func indexHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Session error in indexHandler: %v", err)
		// Continue to login page if there's a session error
	} else if auth, ok := session.Values["authenticated"].(bool); ok && auth {
		http.Redirect(w, r, "/gallery/", http.StatusSeeOther)
		return
	}

	// Check for error parameters
	errorMsg := ""
	if errParam := r.URL.Query().Get("error"); errParam == "incorrect_password" {
		errorMsg = "Incorrect password. Please try again."
	}

	if err := templates.ExecuteTemplate(w, "login.html", PageData{Error: errorMsg}); err != nil {
		log.Printf("Error executing login template: %v", err)
		http.Error(w, "Error rendering login page", http.StatusInternalServerError)
	}
}

// loginHandler processes the login form
func loginHandler(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("password")
	if password == "" {
		if err := templates.ExecuteTemplate(w, "login.html", PageData{Error: "Password required"}); err != nil {
			log.Printf("Error executing login template: %v", err)
			http.Error(w, "Error rendering login page", http.StatusInternalServerError)
		}
		return
	}

	// Rate limit login attempts
	clientIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		clientIP = host
	}
	delay, allowed := loginDelay(clientIP)
	if !allowed {
		http.Error(w, "Too many login attempts. Please try again later.", http.StatusTooManyRequests)
		return
	}
	time.Sleep(delay)

	// Store password hash in session for later decryption
	// We don't store the actual password
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session: %v", err)
		if err := templates.ExecuteTemplate(w, "login.html", PageData{Error: "Session error, please try again"}); err != nil {
			log.Printf("Error executing login template: %v", err)
			http.Error(w, "Error rendering login page", http.StatusInternalServerError)
		}
		return
	}

	session.Values["password_hash"] = hashPassword(password)
	session.Values["authenticated"] = true

	if err := session.Save(r, w); err != nil {
		log.Printf("Failed to save session: %v", err)
		if err := templates.ExecuteTemplate(w, "login.html", PageData{Error: "Failed to save session"}); err != nil {
			log.Printf("Error executing login template: %v", err)
			http.Error(w, "Error rendering login page", http.StatusInternalServerError)
		}
		return
	}

	http.Redirect(w, r, "/gallery/", http.StatusSeeOther)
}

// galleryHandler shows the contents of the gallery or a specific directory
func galleryHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in galleryHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		log.Printf("Failed to retrieve password hash from session")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	vars := mux.Vars(r)
	requestPath := vars["path"]
	if requestPath == "" {
		requestPath = "/"
	}

	// Sanitize the path to prevent directory traversal
	cleanPath := filepath.Clean(requestPath)
	cleanPath = strings.Replace(cleanPath, "\\", "/", -1) // Normalize backslashes
	if cleanPath != "/" && strings.HasPrefix(cleanPath, "/") {
		cleanPath = cleanPath[1:] // Remove leading slash for proper joining
	}

	// Ensure we're not accessing anything outside gallery directory
	fsPath := filepath.Join(galleryDir, cleanPath)
	if !strings.HasPrefix(fsPath, galleryDir) {
		if err := templates.ExecuteTemplate(w, "gallery.html", PageData{
			Error:       "Invalid directory path",
			CurrentPath: cleanPath,
			Breadcrumbs: buildBreadcrumbs(cleanPath, passwordHash),
		}); err != nil {
			log.Printf("Error executing template: %v", err)
			http.Error(w, "Error rendering template", http.StatusInternalServerError)
		}
		return
	}

	info, err := os.Stat(fsPath)
	if os.IsNotExist(err) {
		if err := templates.ExecuteTemplate(w, "gallery.html", PageData{
			Error:       "Path does not exist",
			CurrentPath: cleanPath,
			Breadcrumbs: buildBreadcrumbs(cleanPath, passwordHash),
		}); err != nil {
			log.Printf("Error executing template: %v", err)
			http.Error(w, "Error rendering template", http.StatusInternalServerError)
		}
		return
	}

	if !info.IsDir() {
		http.Error(w, "Not a directory", http.StatusBadRequest)
		return
	}

	// Read directory contents
	files, err := os.ReadDir(fsPath)
	if err != nil {
		http.Error(w, "Error reading directory", http.StatusInternalServerError)
		return
	}

	var items []GalleryItem
	var wrongPasswordDetected bool
	var decryptFailures, encryptedCount int

	for _, file := range files {
		name := file.Name()

		// For both directories and files, check if they have the encrypted extension
		if strings.HasSuffix(name, encryptedExt) {
			encryptedCount++
			encName := strings.TrimSuffix(name, encryptedExt)
			decryptedName, err := decryptFileName(encName, passwordHash)

			if err != nil {
				// If we have a password verification error, note that
				if strings.Contains(err.Error(), "incorrect password") {
					wrongPasswordDetected = true
				}
				decryptFailures++
				continue
			}

			itemPath := filepath.Join(cleanPath, name)
			// Remove leading slash if present
			if itemPath != "/" && strings.HasPrefix(itemPath, "/") {
				itemPath = itemPath[1:]
			}

			items = append(items, GalleryItem{
				Name:    decryptedName,
				IsDir:   file.IsDir(),
				Path:    itemPath,
				EncPath: name,
			})
		}
	}

	if decryptFailures > 0 {
		log.Printf("Failed to decrypt %d of %d filenames in %s", decryptFailures, encryptedCount, fsPath)
	}

	// If we detected wrong password and couldn't decrypt any files
	if wrongPasswordDetected && len(items) == 0 {
		// Invalidate the user's session
		session.Values["authenticated"] = false
		session.Values["password_hash"] = ""
		if err := session.Save(r, w); err != nil {
			log.Printf("Error saving session: %v", err)
		}

		// Redirect to login page with error
		http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
		return
	}

	if err := templates.ExecuteTemplate(w, "gallery.html", PageData{
		CurrentPath:    cleanPath,
		Items:          items,
		Breadcrumbs:    buildBreadcrumbs(cleanPath, passwordHash),
		MaxUploadBytes: maxUploadBytes,
	}); err != nil {
		log.Printf("Error executing template: %v", err)
		http.Error(w, "Error rendering template", http.StatusInternalServerError)
	}
}

// viewHandler decrypts and serves a file for viewing with Range request support for videos
func viewHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in viewHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in viewHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		log.Printf("Failed to retrieve password hash from session in viewHandler")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	vars := mux.Vars(r)
	requestPath := vars["path"]
	if requestPath == "" {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Sanitize the path to prevent directory traversal
	cleanPath := filepath.Clean(requestPath)
	cleanPath = strings.Replace(cleanPath, "\\", "/", -1) // Normalize backslashes
	if cleanPath != "/" && strings.HasPrefix(cleanPath, "/") {
		cleanPath = cleanPath[1:] // Remove leading slash for proper joining
	}

	// Construct the file path
	filePath := filepath.Join(galleryDir, cleanPath)
	if !strings.HasPrefix(filePath, galleryDir) {
		http.Error(w, "Invalid file path", http.StatusBadRequest)
		return
	}

	if !strings.HasSuffix(filePath, encryptedExt) {
		filePath += encryptedExt
	}

	// Check if file exists
	if _, err := os.Stat(filePath); os.IsNotExist(err) {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	// Determine content type first
	originalName := strings.TrimSuffix(filepath.Base(requestPath), encryptedExt)
	decryptedName, err := decryptFileName(originalName, passwordHash)
	if err != nil {
		// Check if this is a password error
		if strings.Contains(err.Error(), "incorrect password") {
			// Invalidate the user's session
			session.Values["authenticated"] = false
			session.Values["password_hash"] = ""
			if err := session.Save(r, w); err != nil {
				log.Printf("Error saving session: %v", err)
			}

			// Redirect to login page with error
			http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
			return
		}

		http.Error(w, "Error decrypting filename", http.StatusInternalServerError)
		return
	}

	contentType := "application/octet-stream"
	isVideo := false
	switch strings.ToLower(filepath.Ext(decryptedName)) {
	case ".jpg", ".jpeg":
		contentType = "image/jpeg"
	case ".png":
		contentType = "image/png"
	case ".gif":
		contentType = "image/gif"
	case ".pdf":
		contentType = "application/pdf"
	// Video formats - iPhone, Android and common formats
	case ".mp4":
		contentType = "video/mp4"
		isVideo = true
	case ".mov":
		contentType = "video/quicktime"
		isVideo = true
	case ".avi":
		contentType = "video/x-msvideo"
		isVideo = true
	case ".mkv":
		contentType = "video/x-matroska"
		isVideo = true
	case ".webm":
		contentType = "video/webm"
		isVideo = true
	case ".3gp":
		contentType = "video/3gpp"
		isVideo = true
	case ".flv":
		contentType = "video/x-flv"
		isVideo = true
	case ".wmv":
		contentType = "video/x-ms-wmv"
		isVideo = true
	case ".m4v":
		contentType = "video/x-m4v"
		isVideo = true
	}

	// For video files, use range-aware serving to support Mobile Safari
	if isVideo {
		err = serveVideoFile(w, r, filePath, passwordHash, contentType, decryptedName)
		if err != nil {
			// Check if this is a password error
			if strings.Contains(err.Error(), "incorrect password") {
				// Invalidate the user's session
				session.Values["authenticated"] = false
				session.Values["password_hash"] = ""
				if err := session.Save(r, w); err != nil {
					log.Printf("Error saving session: %v", err)
				}

				// Redirect to login page with error
				http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
				return
			}

			http.Error(w, "Error serving file", http.StatusInternalServerError)
		}
		return
	}

	// For non-video files, use the original method (decrypt entire file)
	decryptedData, err := decryptFile(filePath, passwordHash)
	if err != nil {
		// Check if this is a password error
		if strings.Contains(err.Error(), "incorrect password") {
			// Invalidate the user's session
			session.Values["authenticated"] = false
			session.Values["password_hash"] = ""
			if err := session.Save(r, w); err != nil {
				log.Printf("Error saving session: %v", err)
			}

			// Redirect to login page with error
			http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
			return
		}

		http.Error(w, "Error serving file", http.StatusInternalServerError)
		return
	}

	// Send the file to the client
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(decryptedData)))
	if _, err := w.Write(decryptedData); err != nil {
		log.Printf("Error writing response: %v", err)
		// Error is already sent to client, nothing more we can do here
	}
}

// serveVideoFile serves video files with Range request support for Mobile Safari compatibility
func serveVideoFile(w http.ResponseWriter, r *http.Request, filePath, passwordHash, contentType, decryptedName string) error {
	// Get the decrypted file size first
	decryptedSize, err := getDecryptedFileSize(filePath, passwordHash)
	if err != nil {
		return err
	}

	// Set content type and basic headers
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=\"%s\"", decryptedName))
	// Add headers that Mobile Safari expects for video playback
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	// Handle Range requests
	rangeHeader := r.Header.Get("Range")
	if rangeHeader == "" {
		// No range request - serve the entire file
		w.Header().Set("Content-Length", fmt.Sprintf("%d", decryptedSize))
		return streamDecryptedFile(w, filePath, passwordHash, 0, decryptedSize-1)
	}

	// Parse the Range header
	ranges, err := parseRangeHeader(rangeHeader, decryptedSize)
	if err != nil {
		http.Error(w, "Invalid Range header", http.StatusRequestedRangeNotSatisfiable)
		return err
	}

	if len(ranges) == 0 {
		http.Error(w, "Invalid Range header", http.StatusRequestedRangeNotSatisfiable)
		return fmt.Errorf("no valid ranges")
	}

	// For simplicity, only handle single range requests (most common case)
	if len(ranges) > 1 {
		// Multiple ranges not supported for now - serve entire file
		w.Header().Set("Content-Length", fmt.Sprintf("%d", decryptedSize))
		return streamDecryptedFile(w, filePath, passwordHash, 0, decryptedSize-1)
	}

	// Handle single range request
	start := ranges[0].start
	end := ranges[0].end
	if end >= decryptedSize {
		end = decryptedSize - 1
	}

	contentLength := end - start + 1
	w.Header().Set("Content-Length", fmt.Sprintf("%d", contentLength))
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, decryptedSize))
	w.WriteHeader(http.StatusPartialContent)

	return streamDecryptedFile(w, filePath, passwordHash, start, end)
}

// httpRange represents a single HTTP range
type httpRange struct {
	start int64
	end   int64
}

// parseRangeHeader parses HTTP Range header and returns list of ranges
func parseRangeHeader(rangeHeader string, size int64) ([]httpRange, error) {
	if !strings.HasPrefix(rangeHeader, "bytes=") {
		return nil, fmt.Errorf("invalid range header format")
	}

	rangeSpec := strings.TrimPrefix(rangeHeader, "bytes=")
	ranges := strings.Split(rangeSpec, ",")
	var result []httpRange

	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}

		var start, end int64
		var err error

		if strings.HasPrefix(r, "-") {
			// Suffix-byte-range-spec
			suffix := strings.TrimPrefix(r, "-")
			suffixLength, err := strconv.ParseInt(suffix, 10, 64)
			if err != nil {
				continue
			}
			start = size - suffixLength
			if start < 0 {
				start = 0
			}
			end = size - 1
		} else {
			// Range-spec or byte-range-spec
			parts := strings.Split(r, "-")
			if len(parts) != 2 {
				continue
			}

			start, err = strconv.ParseInt(parts[0], 10, 64)
			if err != nil {
				continue
			}

			if parts[1] == "" {
				// byte-range-spec with no end
				end = size - 1
			} else {
				end, err = strconv.ParseInt(parts[1], 10, 64)
				if err != nil {
					continue
				}
			}
		}

		if start >= 0 && start < size && end >= start && end < size {
			result = append(result, httpRange{start: start, end: end})
		}
	}

	return result, nil
}

// getDecryptedFileSize returns the size of the decrypted file without fully decrypting it
func getDecryptedFileSize(filePath, passwordHash string) (int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, err
	}
	versionBuf := make([]byte, 1)
	_, readErr := f.Read(versionBuf)
	f.Close()
	if readErr != nil {
		return 0, readErr
	}

	fileInfo, err := os.Stat(filePath)
	if err != nil {
		return 0, err
	}
	encryptedSize := fileInfo.Size()

	if versionBuf[0] == fileFormatV2Magic {
		// v2: 1 (version) + 16 (IV) + 32 (HMAC) = 49 bytes overhead
		if encryptedSize < fileV2Overhead {
			return 0, fmt.Errorf("encrypted file is too small")
		}
		return encryptedSize - fileV2Overhead, nil
	}

	// v1: 16 (IV) + 8 (MAC size header) + 32 (MAC) = 56 bytes overhead
	if encryptedSize < fileV1Overhead {
		return 0, fmt.Errorf("encrypted file is too small")
	}
	return encryptedSize - fileV1Overhead, nil
}

// streamDecryptedFileV1 streams a portion of the decrypted file with memory-efficient HMAC verification (v1 format)
func streamDecryptedFileV1(w io.Writer, filePath, passwordHash string, start, end int64) error {
	// Open the encrypted file
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	// Read the IV
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(f, iv); err != nil {
		return fmt.Errorf("file is corrupted or too small: %v", err)
	}

	// Read the HMAC size
	macSizeBuf := make([]byte, 8)
	if _, err := io.ReadFull(f, macSizeBuf); err != nil {
		return fmt.Errorf("file is corrupted (missing HMAC size): %v", err)
	}
	macSize := int(macSizeBuf[0])
	if macSize <= 0 || macSize > 64 {
		return fmt.Errorf("file has invalid MAC size: %d", macSize)
	}

	// Read the HMAC
	mac := make([]byte, macSize)
	if _, err := io.ReadFull(f, mac); err != nil {
		return fmt.Errorf("file is corrupted (missing HMAC): %v", err)
	}

	// Get file size
	fileInfo, err := f.Stat()
	if err != nil {
		return err
	}
	encryptedSize := fileInfo.Size() - int64(aes.BlockSize) - 8 - int64(macSize)
	if encryptedSize <= 0 {
		return fmt.Errorf("file is corrupted (no encrypted data)")
	}

	// PASS 1: Verify HMAC using streaming (memory efficient)
	// Read file in chunks to avoid loading entire file into memory
	chunkSize := int64(64 * 1024) // 64KB chunks - balance between memory and performance
	h := hmac.New(sha256.New, []byte(passwordHash))
	chunk := make([]byte, chunkSize)
	bytesRemaining := encryptedSize

	for bytesRemaining > 0 {
		// Calculate how much to read this iteration
		bytesToRead := chunkSize
		if bytesRemaining < chunkSize {
			bytesToRead = bytesRemaining
		}

		// Read chunk
		n, err := io.ReadFull(f, chunk[:bytesToRead])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fmt.Errorf("file is corrupted (read error during HMAC verification): %v", err)
		}

		// Update HMAC with this chunk
		h.Write(chunk[:n])
		bytesRemaining -= int64(n)

		// If we've read all data, stop
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}

	// Verify HMAC
	expectedMAC := h.Sum(nil)
	if !hmac.Equal(mac, expectedMAC) {
		return fmt.Errorf("decryption failed: incorrect password or tampered file")
	}

	// PASS 2: Read encrypted data up to end position and decrypt
	// We need to seek back to the start of encrypted data (after IV, HMAC size, and HMAC)
	_, err = f.Seek(int64(aes.BlockSize)+8+int64(macSize), io.SeekStart)
	if err != nil {
		return fmt.Errorf("failed to seek in file: %v", err)
	}

	// Calculate which part of the encrypted data we need to decrypt
	// Since we're using CFB mode, we need to decrypt from the beginning up to our end point
	// But we only write the requested range
	endByte := end + 1
	if endByte > encryptedSize {
		endByte = encryptedSize
	}

	// Read encrypted data up to end position in chunks
	encryptedData := make([]byte, endByte)
	bytesRead := int64(0)
	for bytesRead < endByte {
		bytesToRead := chunkSize
		if remaining := endByte - bytesRead; remaining < chunkSize {
			bytesToRead = remaining
		}

		n, err := io.ReadFull(f, encryptedData[bytesRead:bytesRead+bytesToRead])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fmt.Errorf("file is corrupted (read error during data extraction): %v", err)
		}
		bytesRead += int64(n)

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}

	// Create cipher for decryption
	block, err := createAESCipher(passwordHash)
	if err != nil {
		return err
	}

	// Decrypt the required portion
	stream := cipher.NewCFBDecrypter(block, iv)
	decryptedData := make([]byte, endByte)
	stream.XORKeyStream(decryptedData, encryptedData[:endByte])

	// Write only the requested range
	rangeData := decryptedData[start:endByte]
	_, err = w.Write(rangeData)
	return err
}

// thumbnailHandler decrypts and serves a thumbnail image
func thumbnailHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in thumbnailHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in thumbnailHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		log.Printf("Failed to retrieve password hash from session in thumbnailHandler")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	vars := mux.Vars(r)
	requestPath := vars["path"]
	if requestPath == "" {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Sanitize the path to prevent directory traversal
	cleanPath := filepath.Clean(requestPath)
	cleanPath = strings.Replace(cleanPath, "\\", "/", -1) // Normalize backslashes
	if cleanPath != "/" && strings.HasPrefix(cleanPath, "/") {
		cleanPath = cleanPath[1:] // Remove leading slash for proper joining
	}

	// Construct the thumbnail file path
	thumbnailPath := filepath.Join(thumbnailsDir, cleanPath)
	if !strings.HasPrefix(thumbnailPath, thumbnailsDir) {
		http.Error(w, "Invalid thumbnail path", http.StatusBadRequest)
		return
	}

	if !strings.HasSuffix(thumbnailPath, encryptedExt) {
		thumbnailPath += encryptedExt
	}

	// Check if thumbnail exists
	if _, err := os.Stat(thumbnailPath); os.IsNotExist(err) {
		// Thumbnail doesn't exist, try to generate it from the original file
		originalFilePath := filepath.Join(galleryDir, cleanPath)
		if !strings.HasSuffix(originalFilePath, encryptedExt) {
			originalFilePath += encryptedExt
		}

		// Check if original file exists
		if _, err := os.Stat(originalFilePath); os.IsNotExist(err) {
			// Original file doesn't exist, send a generic placeholder
			encFileName := filepath.Base(strings.TrimSuffix(cleanPath, encryptedExt))
			originalFileName, decryptErr := decryptFileName(encFileName, passwordHash)

			var placeholderData []byte
			if decryptErr != nil {
				placeholderData = generatePlaceholderImage("unknown.file")
			} else {
				placeholderData = generatePlaceholderImage(originalFileName)
			}

			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Cache-Control", "public, max-age=300")
			if _, err := w.Write(placeholderData); err != nil {
				log.Printf("Error writing placeholder response: %v", err)
			}
			return
		}

		// Decrypt the original filename to determine file type
		encFileName := filepath.Base(strings.TrimSuffix(cleanPath, encryptedExt))
		originalFileName, err := decryptFileName(encFileName, passwordHash)
		if err != nil {
			// Can't decrypt filename, check for password error
			if strings.Contains(err.Error(), "incorrect password") {
				session.Values["authenticated"] = false
				session.Values["password_hash"] = ""
				if err := session.Save(r, w); err != nil {
					log.Printf("Error saving session: %v", err)
				}
				http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
				return
			}

			// Generate placeholder for unknown file
			placeholderData := generatePlaceholderImage("unknown.file")
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Cache-Control", "public, max-age=300")
			if _, err := w.Write(placeholderData); err != nil {
				log.Printf("Error writing placeholder response: %v", err)
			}
			return
		}

		// Check if this is an image or video file that we can generate a thumbnail for
		if isImageFile(originalFileName) || isVideoFile(originalFileName) {
			// Try to decrypt and read the original file
			originalData, err := decryptFile(originalFilePath, passwordHash)
			if err != nil {
				// Check if this is a password error
				if strings.Contains(err.Error(), "incorrect password") {
					session.Values["authenticated"] = false
					session.Values["password_hash"] = ""
					if err := session.Save(r, w); err != nil {
						log.Printf("Error saving session: %v", err)
					}
					http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
					return
				}

				log.Printf("Warning: Failed to decrypt original file for thumbnail generation %s: %v", originalFileName, err)
				// Generate placeholder instead
				placeholderData := generatePlaceholderImage(originalFileName)
				w.Header().Set("Content-Type", "image/jpeg")
				w.Header().Set("Cache-Control", "public, max-age=300")
				if _, err := w.Write(placeholderData); err != nil {
					log.Printf("Error writing placeholder response: %v", err)
				}
				return
			}

			// Generate thumbnail from original data
			thumbnailData, err := createThumbnail(originalData, originalFileName, passwordHash)
			if err != nil {
				log.Printf("Warning: Failed to generate thumbnail for existing file %s: %v", originalFileName, err)
				// Generate placeholder instead
				placeholderData := generatePlaceholderImage(originalFileName)
				w.Header().Set("Content-Type", "image/jpeg")
				w.Header().Set("Cache-Control", "public, max-age=300")
				if _, err := w.Write(placeholderData); err != nil {
					log.Printf("Error writing placeholder response: %v", err)
				}
				return
			}

			// Save the generated thumbnail for future use
			thumbnailDir := filepath.Dir(thumbnailPath)
			err = os.MkdirAll(thumbnailDir, 0750)
			if err != nil {
				log.Printf("Warning: Failed to create thumbnail directory: %v", err)
			} else {
				err = encryptAndSaveFile(thumbnailData, thumbnailPath, passwordHash)
				if err != nil {
					log.Printf("Warning: Failed to save generated thumbnail for %s: %v", originalFileName, err)
				} else {
					log.Printf("Generated and saved thumbnail for existing file: %s", originalFileName)
				}
			}

			// Serve the generated thumbnail
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			if _, err := w.Write(thumbnailData); err != nil {
				log.Printf("Error writing thumbnail response: %v", err)
			}
			return
		} else {
			// Not an image or video file, generate placeholder
			placeholderData := generatePlaceholderImage(originalFileName)
			w.Header().Set("Content-Type", "image/jpeg")
			w.Header().Set("Cache-Control", "public, max-age=300")
			if _, err := w.Write(placeholderData); err != nil {
				log.Printf("Error writing placeholder response: %v", err)
			}
			return
		}
	}

	// Decrypt and serve the existing thumbnail
	decryptedData, err := decryptFile(thumbnailPath, passwordHash)
	if err != nil {
		// Check if this is a password error
		if strings.Contains(err.Error(), "incorrect password") {
			// Invalidate the user's session
			session.Values["authenticated"] = false
			session.Values["password_hash"] = ""
			if err := session.Save(r, w); err != nil {
				log.Printf("Error saving session: %v", err)
			}

			// Redirect to login page with error
			http.Redirect(w, r, "/?error=incorrect_password", http.StatusSeeOther)
			return
		}

		http.Error(w, "Error serving thumbnail", http.StatusInternalServerError)
		return
	}

	// Send the thumbnail as JPEG
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Cache-Control", "public, max-age=3600") // Cache for 1 hour
	if _, err := w.Write(decryptedData); err != nil {
		log.Printf("Error writing thumbnail response: %v", err)
	}
}

// uploadHandler handles file uploads
func uploadHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in uploadHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in uploadHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		log.Printf("Failed to retrieve password hash from session in uploadHandler")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Reject oversized uploads before anything reads the body.
	// Allow 1 MB on top of the file for multipart headers and form fields.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+1<<20)
	if err := r.ParseMultipartForm(10 << 20); err != nil { // 10 MB max memory
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			http.Error(w, fmt.Sprintf("File too large (max %d MB)", maxUploadBytes>>20), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Error parsing form", http.StatusBadRequest)
		return
	}

	// Get the directory to upload to
	currentDir := r.FormValue("currentDir")
	if currentDir == "" {
		currentDir = "/"
	}

	// Check for obvious path traversal attempts before sanitization
	if strings.Contains(currentDir, "..") {
		http.Error(w, "Invalid upload directory", http.StatusBadRequest)
		return
	}

	// Sanitize the path to prevent directory traversal
	cleanDir := filepath.FromSlash(filepath.Clean("/" + strings.Trim(currentDir, "/")))
	cleanDir = strings.Replace(cleanDir, "\\", "/", -1) // Normalize backslashes
	if cleanDir != "/" && strings.HasPrefix(cleanDir, "/") {
		cleanDir = cleanDir[1:] // Remove leading slash for proper joining
	}

	targetDir := filepath.Join(galleryDir, cleanDir)
	if !strings.HasPrefix(targetDir, galleryDir) {
		http.Error(w, "Invalid upload directory", http.StatusBadRequest)
		return
	}

	// Check if the target directory exists
	info, err := os.Stat(targetDir)
	if os.IsNotExist(err) {
		http.Error(w, "Upload directory does not exist", http.StatusNotFound)
		return
	}

	// Ensure it's a directory
	if !info.IsDir() {
		http.Error(w, "Upload target is not a directory", http.StatusBadRequest)
		return
	}

	// Check if the request contains multiple files or a single file
	files := r.MultipartForm.File["files"]
	if len(files) == 0 {
		// Fallback to the old "file" field name for backward compatibility
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "No files received", http.StatusBadRequest)
			return
		}
		defer file.Close()

		// Encrypt the filename
		encFileName, err := encryptFileName(header.Filename, passwordHash)
		if err != nil {
			http.Error(w, "Error encrypting filename", http.StatusInternalServerError)
			return
		}

		// Encrypt and save the file using streaming
		encryptedPath := filepath.Join(targetDir, encFileName+encryptedExt)
		err = encryptAndSaveFileStream(file, encryptedPath, passwordHash)
		if err != nil {
			http.Error(w, "Error saving encrypted file", http.StatusInternalServerError)
			return
		}

		// Generate thumbnail: for video files use placeholder to avoid loading large files into memory
		if isImageFile(header.Filename) || isVideoFile(header.Filename) {
			var thumbnailData []byte
			if seeker, ok := file.(io.Seeker); ok && isVideoFile(header.Filename) {
				// Stream the video to a temp file for ffmpeg instead of reading it into memory
				var err error
				seeker.Seek(0, io.SeekStart)
				thumbnailData, err = generateVideoThumbnailFromReader(file, header.Filename)
				if err != nil {
					log.Printf("Warning: Failed to generate thumbnail for %s: %v", header.Filename, err)
					thumbnailData = generatePlaceholderImage(header.Filename)
				}
			} else if isVideoFile(header.Filename) {
				thumbnailData = generatePlaceholderImage(header.Filename)
			} else if seeker, ok := file.(io.Seeker); ok {
				seeker.Seek(0, io.SeekStart)
				fileData, err := io.ReadAll(file)
				if err == nil {
					thumbnailData, err = createThumbnail(fileData, header.Filename, passwordHash)
					if err != nil {
						log.Printf("Warning: Failed to generate thumbnail for %s: %v", header.Filename, err)
						thumbnailData = generatePlaceholderImage(header.Filename)
					}
				}
			}
			if thumbnailData != nil {
				thumbnailDir := filepath.Join(thumbnailsDir, cleanDir)
				if err := os.MkdirAll(thumbnailDir, 0750); err != nil {
					log.Printf("Warning: Failed to create thumbnail directory: %v", err)
				} else {
					thumbnailPath := filepath.Join(thumbnailDir, encFileName+encryptedExt)
					if err := encryptAndSaveFile(thumbnailData, thumbnailPath, passwordHash); err != nil {
						log.Printf("Warning: Failed to save thumbnail for %s: %v", header.Filename, err)
					}
				}
			}
		}
	} else {
		// Process multiple files
		for _, fileHeader := range files {
			// Open the uploaded file
			file, err := fileHeader.Open()
			if err != nil {
				http.Error(w, "Error processing uploaded file", http.StatusInternalServerError)
				continue
			}
			defer file.Close()

			// Encrypt the filename
			encFileName, err := encryptFileName(fileHeader.Filename, passwordHash)
			if err != nil {
				http.Error(w, "Error processing uploaded file", http.StatusInternalServerError)
				continue
			}

			// Encrypt and save the file using streaming
			encryptedPath := filepath.Join(targetDir, encFileName+encryptedExt)
			err = encryptAndSaveFileStream(file, encryptedPath, passwordHash)
			if err != nil {
				http.Error(w, "Error saving file", http.StatusInternalServerError)
				continue
			}

			// Generate thumbnail: for video files use placeholder to avoid loading large files into memory
			if isImageFile(fileHeader.Filename) || isVideoFile(fileHeader.Filename) {
				var thumbnailData []byte
				if seeker, ok := file.(io.Seeker); ok && isVideoFile(fileHeader.Filename) {
					// Stream the video to a temp file for ffmpeg instead of reading it into memory
					var err error
					seeker.Seek(0, io.SeekStart)
					thumbnailData, err = generateVideoThumbnailFromReader(file, fileHeader.Filename)
					if err != nil {
						log.Printf("Warning: Failed to generate thumbnail for %s: %v", fileHeader.Filename, err)
						thumbnailData = generatePlaceholderImage(fileHeader.Filename)
					}
				} else if isVideoFile(fileHeader.Filename) {
					thumbnailData = generatePlaceholderImage(fileHeader.Filename)
				} else if seeker, ok := file.(io.Seeker); ok {
					seeker.Seek(0, io.SeekStart)
					fileData, err := io.ReadAll(file)
					if err == nil {
						thumbnailData, err = createThumbnail(fileData, fileHeader.Filename, passwordHash)
						if err != nil {
							log.Printf("Warning: Failed to generate thumbnail for %s: %v", fileHeader.Filename, err)
							thumbnailData = generatePlaceholderImage(fileHeader.Filename)
						}
					}
				}
				if thumbnailData != nil {
					thumbnailDir := filepath.Join(thumbnailsDir, cleanDir)
					if err := os.MkdirAll(thumbnailDir, 0750); err != nil {
						log.Printf("Warning: Failed to create thumbnail directory: %v", err)
					} else {
						thumbnailPath := filepath.Join(thumbnailDir, encFileName+encryptedExt)
						if err := encryptAndSaveFile(thumbnailData, thumbnailPath, passwordHash); err != nil {
							log.Printf("Warning: Failed to save thumbnail for %s: %v", fileHeader.Filename, err)
						}
					}
				}
			}
		}
	}

	// Construct proper redirect path using safe validation
	redirectPath := validateRedirectPath(cleanDir)

	http.Redirect(w, r, redirectPath, http.StatusSeeOther)
}

// createDirHandler creates a new directory
func createDirHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in createDirHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in createDirHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		log.Printf("Failed to retrieve password hash from session in createDirHandler")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Get form data
	currentDir := r.FormValue("currentDir")
	if currentDir == "" {
		currentDir = "/"
	}

	dirName := r.FormValue("dirName")
	if dirName == "" {
		http.Error(w, "Directory name is required", http.StatusBadRequest)
		return
	}

	// Check for obvious path traversal attempts before sanitization
	if strings.Contains(currentDir, "..") {
		http.Error(w, "Invalid directory path", http.StatusBadRequest)
		return
	}

	// Sanitize the directory path to prevent directory traversal
	cleanDir := filepath.FromSlash(filepath.Clean("/" + strings.Trim(currentDir, "/")))
	cleanDir = strings.Replace(cleanDir, "\\", "/", -1) // Normalize backslashes
	if cleanDir != "/" && strings.HasPrefix(cleanDir, "/") {
		cleanDir = cleanDir[1:] // Remove leading slash for proper joining
	}

	// Check if the parent directory exists
	parentDir := filepath.Join(galleryDir, cleanDir)
	if !strings.HasPrefix(parentDir, galleryDir) {
		http.Error(w, "Invalid directory path", http.StatusBadRequest)
		return
	}

	info, err := os.Stat(parentDir)
	if os.IsNotExist(err) {
		http.Error(w, "Parent directory does not exist", http.StatusNotFound)
		return
	}

	// Ensure it's a directory
	if !info.IsDir() {
		http.Error(w, "Parent path is not a directory", http.StatusBadRequest)
		return
	}

	// Sanitize directory name - prevent any path traversal attempts in the name itself
	dirName = filepath.Base(dirName)

	// Encrypt the directory name
	encDirName, err := encryptFileName(dirName, passwordHash)
	if err != nil {
		http.Error(w, "Error encrypting directory name", http.StatusInternalServerError)
		return
	}

	// Create the directory
	newDirPath := filepath.Join(galleryDir, cleanDir, encDirName+encryptedExt)
	err = os.MkdirAll(newDirPath, 0750)
	if err != nil {
		http.Error(w, "Error creating directory", http.StatusInternalServerError)
		return
	}

	// Construct proper redirect path using safe validation
	redirectPath := validateRedirectPath(cleanDir)

	http.Redirect(w, r, redirectPath, http.StatusSeeOther)
}

// deleteHandler removes a file or directory
func deleteHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in deleteHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in deleteHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Get the path to delete
	itemPath := r.FormValue("path")
	if itemPath == "" {
		http.Error(w, "Path is required", http.StatusBadRequest)
		return
	}

	// Get the current directory (for redirection after deletion)
	currentDir := r.FormValue("currentDir")
	if currentDir == "" {
		currentDir = "/"
	}

	// Check for obvious path traversal attempts before sanitization
	if strings.Contains(itemPath, "..") || strings.Contains(currentDir, "..") {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Sanitize the item path to prevent directory traversal
	cleanItemPath := filepath.FromSlash(filepath.Clean("/" + strings.Trim(itemPath, "/")))
	cleanItemPath = strings.Replace(cleanItemPath, "\\", "/", -1) // Normalize backslashes
	if cleanItemPath != "/" && strings.HasPrefix(cleanItemPath, "/") {
		cleanItemPath = cleanItemPath[1:] // Remove leading slash for proper joining
	}

	// Sanitize the current directory path
	cleanDir := filepath.FromSlash(filepath.Clean("/" + strings.Trim(currentDir, "/")))
	cleanDir = strings.Replace(cleanDir, "\\", "/", -1) // Normalize backslashes
	if cleanDir != "/" && strings.HasPrefix(cleanDir, "/") {
		cleanDir = cleanDir[1:] // Remove leading slash for proper joining
	}

	// Validate and sanitize the path to prevent directory traversal
	fullPath := filepath.Join(galleryDir, cleanItemPath)
	if !strings.HasPrefix(fullPath, galleryDir) {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Check if the item exists
	info, err := os.Stat(fullPath)
	if os.IsNotExist(err) {
		http.Error(w, "Item does not exist", http.StatusNotFound)
		return
	}

	// Remove the item (recursively if it's a directory)
	var removeErr error
	if info.IsDir() {
		removeErr = os.RemoveAll(fullPath)
	} else {
		removeErr = os.Remove(fullPath)
	}

	if removeErr != nil {
		http.Error(w, "Error removing item", http.StatusInternalServerError)
		return
	}

	// Also remove the corresponding thumbnail file or directory
	thumbnailPath := filepath.Join(thumbnailsDir, cleanItemPath)
	if strings.HasPrefix(thumbnailPath, thumbnailsDir) {
		// Check if thumbnail exists before trying to remove it
		if _, err := os.Stat(thumbnailPath); err == nil {
			var thumbnailRemoveErr error
			if info.IsDir() {
				// Remove thumbnail directory recursively
				thumbnailRemoveErr = os.RemoveAll(thumbnailPath)
			} else {
				// Remove thumbnail file
				thumbnailRemoveErr = os.Remove(thumbnailPath)
			}

			if thumbnailRemoveErr != nil {
				// Log the error but don't fail the request since the main file was already deleted
				log.Printf("Warning: Failed to remove thumbnail for %s: %v", cleanItemPath, thumbnailRemoveErr)
			}
		}
	}

	// Construct proper redirect path using safe validation
	redirectPath := validateRedirectPath(cleanDir)

	http.Redirect(w, r, redirectPath, http.StatusSeeOther)
}

// renameHandler handles renaming of files and directories
func renameHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in renameHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in renameHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		log.Printf("Failed to retrieve password hash from session in renameHandler")
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Get the path and new name
	itemPath := r.FormValue("path")
	newName := r.FormValue("newName")
	currentDir := r.FormValue("currentDir")

	if itemPath == "" || newName == "" {
		http.Error(w, "Path and new name are required", http.StatusBadRequest)
		return
	}

	if currentDir == "" {
		currentDir = "/"
	}

	// Validate new name - no special characters, not empty
	if strings.ContainsAny(newName, "/\\<>:\"|?*") {
		http.Error(w, "Invalid characters in new name", http.StatusBadRequest)
		return
	}

	// Check for path traversal attempts
	if strings.Contains(itemPath, "..") || strings.Contains(currentDir, "..") || strings.Contains(newName, "..") {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Sanitize the item path
	cleanItemPath := filepath.FromSlash(filepath.Clean("/" + strings.Trim(itemPath, "/")))
	cleanItemPath = strings.Replace(cleanItemPath, "\\", "/", -1)
	if cleanItemPath != "/" && strings.HasPrefix(cleanItemPath, "/") {
		cleanItemPath = cleanItemPath[1:]
	}

	// Sanitize current directory
	cleanDir := filepath.FromSlash(filepath.Clean("/" + strings.Trim(currentDir, "/")))
	cleanDir = strings.Replace(cleanDir, "\\", "/", -1)
	if cleanDir != "/" && strings.HasPrefix(cleanDir, "/") {
		cleanDir = cleanDir[1:]
	}

	// Validate full path
	fullPath := filepath.Join(galleryDir, cleanItemPath)
	if !strings.HasPrefix(fullPath, galleryDir) {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Check if item exists
	info, err := os.Stat(fullPath)
	if os.IsNotExist(err) {
		http.Error(w, "Item does not exist", http.StatusNotFound)
		return
	}

	// Get the encrypted filename from the path
	encFileName := filepath.Base(fullPath)
	if !strings.HasSuffix(encFileName, encryptedExt) {
		encFileName += encryptedExt
	}

	// Decrypt the current filename to verify password
	encNameWithoutExt := strings.TrimSuffix(encFileName, encryptedExt)
	_, err = decryptFileName(encNameWithoutExt, passwordHash)
	if err != nil {
		http.Error(w, "Failed to decrypt filename - incorrect password", http.StatusBadRequest)
		return
	}

	// Encrypt the new name
	newEncName, err := encryptFileName(newName, passwordHash)
	if err != nil {
		http.Error(w, "Failed to encrypt new name", http.StatusInternalServerError)
		return
	}
	newEncName += encryptedExt

	// Construct new paths
	dirPath := filepath.Dir(fullPath)
	newFullPath := filepath.Join(dirPath, newEncName)

	// Check if new name already exists
	if _, err := os.Stat(newFullPath); err == nil {
		http.Error(w, "An item with this name already exists", http.StatusBadRequest)
		return
	}

	// Rename the main file/directory
	if err := os.Rename(fullPath, newFullPath); err != nil {
		log.Printf("Failed to rename item: %v", err)
		http.Error(w, "Failed to rename item", http.StatusInternalServerError)
		return
	}

	// Rename the thumbnail if it exists
	if !info.IsDir() {
		thumbnailPath := filepath.Join(thumbnailsDir, cleanItemPath)
		if !strings.HasSuffix(thumbnailPath, encryptedExt) {
			thumbnailPath += encryptedExt
		}
		if strings.HasPrefix(thumbnailPath, thumbnailsDir) {
			if _, err := os.Stat(thumbnailPath); err == nil {
				newThumbnailPath := filepath.Join(thumbnailsDir, filepath.Join(filepath.Dir(cleanItemPath), newEncName))
				if err := os.Rename(thumbnailPath, newThumbnailPath); err != nil {
					log.Printf("Warning: Failed to rename thumbnail: %v", err)
				}
			}
		}
	} else {
		// For directories, rename the entire thumbnail directory
		thumbnailDirPath := filepath.Join(thumbnailsDir, cleanItemPath)
		if strings.HasPrefix(thumbnailDirPath, thumbnailsDir) {
			if _, err := os.Stat(thumbnailDirPath); err == nil {
				newThumbnailDirPath := filepath.Join(thumbnailsDir, filepath.Join(filepath.Dir(cleanItemPath), newEncName))
				if err := os.Rename(thumbnailDirPath, newThumbnailDirPath); err != nil {
					log.Printf("Warning: Failed to rename thumbnail directory: %v", err)
				}
			}
		}
	}

	redirectPath := validateRedirectPath(cleanDir)
	http.Redirect(w, r, redirectPath, http.StatusSeeOther)
}

// moveHandler handles moving files and directories to a different location
func moveHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in moveHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		log.Printf("Authentication failed in moveHandler: ok=%v, auth=%v", ok, auth)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	// Get the source path, target directory, and current directory
	sourcePath := r.FormValue("sourcePath")
	targetDir := r.FormValue("targetDir")
	currentDir := r.FormValue("currentDir")

	if sourcePath == "" {
		http.Error(w, "Source path is required", http.StatusBadRequest)
		return
	}

	if currentDir == "" {
		currentDir = "/"
	}

	// Check for path traversal attempts
	if strings.Contains(sourcePath, "..") || strings.Contains(currentDir, "..") || strings.Contains(targetDir, "..") {
		http.Error(w, "Invalid path", http.StatusBadRequest)
		return
	}

	// Sanitize source path
	cleanSourcePath := filepath.FromSlash(filepath.Clean("/" + strings.Trim(sourcePath, "/")))
	cleanSourcePath = strings.Replace(cleanSourcePath, "\\", "/", -1)
	if cleanSourcePath != "/" && strings.HasPrefix(cleanSourcePath, "/") {
		cleanSourcePath = cleanSourcePath[1:]
	}

	// Sanitize current directory
	cleanDir := filepath.FromSlash(filepath.Clean("/" + strings.Trim(currentDir, "/")))
	cleanDir = strings.Replace(cleanDir, "\\", "/", -1)
	if cleanDir != "/" && strings.HasPrefix(cleanDir, "/") {
		cleanDir = cleanDir[1:]
	}

	// Sanitize target directory
	cleanTargetDir := filepath.FromSlash(filepath.Clean("/" + strings.Trim(targetDir, "/")))
	cleanTargetDir = strings.Replace(cleanTargetDir, "\\", "/", -1)
	if cleanTargetDir != "/" && strings.HasPrefix(cleanTargetDir, "/") {
		cleanTargetDir = cleanTargetDir[1:]
	}

	// Validate source path
	fullSourcePath := filepath.Join(galleryDir, cleanSourcePath)
	if !strings.HasPrefix(fullSourcePath, galleryDir) {
		http.Error(w, "Invalid source path", http.StatusBadRequest)
		return
	}

	// Check if source exists
	info, err := os.Stat(fullSourcePath)
	if os.IsNotExist(err) {
		http.Error(w, "Source item does not exist", http.StatusNotFound)
		return
	}

	// Validate target directory path
	fullTargetDir := filepath.Join(galleryDir, cleanTargetDir)
	if !strings.HasPrefix(fullTargetDir, galleryDir) {
		http.Error(w, "Invalid target directory", http.StatusBadRequest)
		return
	}

	// Check if target is a directory
	targetInfo, err := os.Stat(fullTargetDir)
	if os.IsNotExist(err) || !targetInfo.IsDir() {
		http.Error(w, "Target directory does not exist", http.StatusBadRequest)
		return
	}

	// Prevent moving a directory into itself or its subdirectories
	if info.IsDir() {
		if strings.HasPrefix(cleanTargetDir, cleanSourcePath+"/") || cleanTargetDir == cleanSourcePath {
			http.Error(w, "Cannot move a directory into itself or its subdirectories", http.StatusBadRequest)
			return
		}
	}

	// Get the encrypted filename from the source path
	encFileName := filepath.Base(fullSourcePath)

	// Construct new path in target directory
	newFullPath := filepath.Join(fullTargetDir, encFileName)

	// Check if item with same name already exists in target
	if _, err := os.Stat(newFullPath); err == nil {
		http.Error(w, "An item with this name already exists in the target directory", http.StatusBadRequest)
		return
	}

	// Move the main file/directory
	if err := os.Rename(fullSourcePath, newFullPath); err != nil {
		log.Printf("Failed to move item: %v", err)
		http.Error(w, "Failed to move item", http.StatusInternalServerError)
		return
	}

	// Move the thumbnail if it exists
	if !info.IsDir() {
		thumbnailSourcePath := filepath.Join(thumbnailsDir, cleanSourcePath)
		if !strings.HasSuffix(thumbnailSourcePath, encryptedExt) {
			thumbnailSourcePath += encryptedExt
		}
		if strings.HasPrefix(thumbnailSourcePath, thumbnailsDir) {
			if _, err := os.Stat(thumbnailSourcePath); err == nil {
				thumbnailTargetPath := filepath.Join(thumbnailsDir, cleanTargetDir, encFileName)
				// Ensure parent directory exists
				if err := os.MkdirAll(filepath.Dir(thumbnailTargetPath), 0755); err != nil {
					log.Printf("Warning: Failed to create thumbnail directory: %v", err)
				}
				if err := os.Rename(thumbnailSourcePath, thumbnailTargetPath); err != nil {
					log.Printf("Warning: Failed to move thumbnail: %v", err)
				}
			}
		}
	} else {
		// For directories, move the entire thumbnail directory
		thumbnailSourceDir := filepath.Join(thumbnailsDir, cleanSourcePath)
		if strings.HasPrefix(thumbnailSourceDir, thumbnailsDir) {
			if _, err := os.Stat(thumbnailSourceDir); err == nil {
				thumbnailTargetDirPath := filepath.Join(thumbnailsDir, cleanTargetDir, encFileName)
				// Ensure parent directory exists
				if err := os.MkdirAll(filepath.Dir(thumbnailTargetDirPath), 0755); err != nil {
					log.Printf("Warning: Failed to create thumbnail directory: %v", err)
				}
				if err := os.Rename(thumbnailSourceDir, thumbnailTargetDirPath); err != nil {
					log.Printf("Warning: Failed to move thumbnail directory: %v", err)
				}
			}
		}
	}

	redirectPath := validateRedirectPath(cleanDir)
	http.Redirect(w, r, redirectPath, http.StatusSeeOther)
}

// getDirectoriesHandler returns a list of all directories for the move operation
func getDirectoriesHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if auth, ok := session.Values["authenticated"].(bool); !ok || !auth {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	passwordHash, ok := session.Values["password_hash"].(string)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	// Get current item path to exclude it and its subdirectories
	itemPath := r.URL.Query().Get("itemPath")

	// Recursively get all directories
	directories := []map[string]string{}
	err = filepath.Walk(galleryDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if !info.IsDir() {
			return nil
		}
		if path == galleryDir {
			return nil // Skip root gallery directory
		}

		// Get relative path from gallery directory
		relPath, err := filepath.Rel(galleryDir, path)
		if err != nil {
			return nil
		}
		relPath = strings.Replace(relPath, "\\", "/", -1)

		// Decrypt the directory name
		encName := info.Name()
		if strings.HasSuffix(encName, encryptedExt) {
			encNameWithoutExt := strings.TrimSuffix(encName, encryptedExt)
			decryptedName, err := decryptFileName(encNameWithoutExt, passwordHash)
			if err != nil {
				return nil
			}

			// Build the full display path with parent directories
			displayPath := "/" + decryptedName
			if filepath.Dir(relPath) != "." {
				// Need to build the full path with decrypted parent names
				parentPath := filepath.Dir(relPath)
				decryptedParentPath := ""
				segments := strings.Split(parentPath, "/")
				for _, seg := range segments {
					if seg == "" {
						continue
					}
					encSeg := seg
					if !strings.HasSuffix(encSeg, encryptedExt) {
						encSeg += encryptedExt
					}
					encSegWithoutExt := strings.TrimSuffix(encSeg, encryptedExt)
					decSeg, err := decryptFileName(encSegWithoutExt, passwordHash)
					if err != nil {
						return nil
					}
					if decryptedParentPath == "" {
						decryptedParentPath = decSeg
					} else {
						decryptedParentPath += "/" + decSeg
					}
				}
				if decryptedParentPath != "" {
					displayPath = "/" + decryptedParentPath + displayPath
				}
			}

			// Skip if this is the item being moved or its subdirectory
			if itemPath != "" {
				cleanItemPath := strings.TrimSuffix(strings.Trim(itemPath, "/"), encryptedExt)
				encItemPath := strings.TrimSuffix(itemPath, "/")
				if strings.HasPrefix(relPath, cleanItemPath+"/") || relPath == cleanItemPath {
					return nil
				}
				if strings.HasPrefix(relPath, encItemPath+"/") || relPath == encItemPath {
					return nil
				}
			}

			directories = append(directories, map[string]string{
				"path":        relPath,
				"displayName": displayPath,
			})
		}
		return nil
	})

	if err != nil {
		http.Error(w, "Failed to list directories", http.StatusInternalServerError)
		return
	}

	// Add root directory option at the beginning
	directories = append([]map[string]string{
		{"path": "", "displayName": "/ (Root)"},
	}, directories...)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(directories)
}

// logoutHandler logs the user out
func logoutHandler(w http.ResponseWriter, r *http.Request) {
	session, err := store.Get(r, "gallery-session")
	if err != nil {
		log.Printf("Failed to get session in logoutHandler: %v", err)
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	session.Values["authenticated"] = false
	session.Values["password_hash"] = ""
	session.Options.MaxAge = -1 // Delete the cookie

	if err := session.Save(r, w); err != nil {
		log.Printf("Failed to save session in logoutHandler: %v", err)
	}

	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// validateRedirectPath ensures redirect paths stay within the application's gallery structure
func validateRedirectPath(cleanDir string) string {
	// Always redirect to gallery paths only
	redirectPath := "/gallery/"
	if cleanDir != "/" && cleanDir != "" {
		// Validate that cleanDir doesn't contain any suspicious patterns
		if strings.Contains(cleanDir, "..") || strings.HasPrefix(cleanDir, "/") {
			// Suspicious path detected, redirect to root gallery
			return "/gallery/"
		}

		// Strip any leading slash from cleanDir to avoid double slashes
		redirectDir := strings.TrimPrefix(cleanDir, "/")
		redirectPath = "/gallery/" + redirectDir
		// Ensure the path ends with a slash for directories
		if !strings.HasSuffix(redirectPath, "/") {
			redirectPath += "/"
		}
	}
	return redirectPath
}

// securityHeaders adds security-related HTTP response headers
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; script-src 'self' 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com; connect-src 'self'")
		if os.Getenv("GO_GAL_SSL_ENABLED") == "true" {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// loginDelay returns the delay to apply before responding and whether the IP is allowed.
// Implements exponential backoff: 1s, 2s, 4s, 8s… capped at maxDelay.
// After maxAttempts the IP is locked for lockoutDuration.
func loginDelay(ip string) (time.Duration, bool) {
	const (
		maxAttempts     = 10
		windowDuration  = 15 * time.Minute
		lockoutDuration = 15 * time.Minute
		maxDelay        = 64 * time.Second
	)

	loginMu.Lock()
	defer loginMu.Unlock()

	// Cleanup stale entries to prevent unbounded memory growth.
	now := time.Now()
	for k, s := range loginCounts {
		if now.After(s.resetAt) && now.After(s.lockedUntil) {
			delete(loginCounts, k)
		}
	}

	state, exists := loginCounts[ip]

	// Hard block: IP is locked out.
	if exists && now.Before(state.lockedUntil) {
		return 0, false
	}

	// Fresh or expired window: reset to first attempt with base 1s delay.
	if !exists || now.After(state.resetAt) {
		loginCounts[ip] = loginAttemptState{count: 1, resetAt: now.Add(windowDuration)}
		return time.Second, true
	}

	state.count++

	// Exponential delay: 2^(count-1) seconds, capped at maxDelay.
	delay := time.Duration(uint(1)<<uint(state.count-1)) * time.Second
	if delay > maxDelay {
		delay = maxDelay
	}

	// Lock out IP after maxAttempts.
	if state.count >= maxAttempts {
		state.lockedUntil = now.Add(lockoutDuration)
	}

	loginCounts[ip] = state
	return delay, true
}

// hashPasswordLegacy uses SHA256 — kept for migration compatibility only
func hashPasswordLegacy(password string) string {
	hasher := sha256.New()
	hasher.Write([]byte(password))
	hasher.Write(saltBytes)
	return hex.EncodeToString(hasher.Sum(nil))
}

// hashPassword creates a secure hash from a password using Argon2id
func hashPassword(password string) string {
	key := argon2.IDKey([]byte(password), saltBytes, 3, 64*1024, 4, 32)
	return hex.EncodeToString(key)
}

// createAESCipher creates an AES cipher from the password hash
func createAESCipher(passwordHash string) (cipher.Block, error) {
	// Use first 32 bytes of the hash as the AES-256 key
	key, _ := hex.DecodeString(passwordHash)
	if len(key) > 32 {
		key = key[:32]
	} else if len(key) < 32 {
		newKey := make([]byte, 32)
		copy(newKey, key)
		key = newKey
	}
	return aes.NewCipher(key)
}

// decryptFileNameV1 is the legacy filename decryption using AES-CFB
func decryptFileNameV1(encryptedHex string, passwordHash string) (string, error) {
	// Convert from hex
	encrypted, err := hex.DecodeString(encryptedHex)
	if err != nil {
		return "", err
	}

	// Ensure we have enough data (at least IV size + validation tag)
	minSize := aes.BlockSize + 4
	if len(encrypted) < minSize {
		return "", errors.New("encrypted data is too short")
	}

	block, err := createAESCipher(passwordHash)
	if err != nil {
		return "", err
	}

	// Extract IV from the first 16 bytes
	iv := encrypted[:aes.BlockSize]
	// The rest is the encrypted data + validation tag
	encryptedData := encrypted[aes.BlockSize : len(encrypted)-4]
	encryptedTag := encrypted[len(encrypted)-4:]

	// Decrypt
	stream := cipher.NewCFBDecrypter(block, iv)
	decrypted := make([]byte, len(encryptedData))
	stream.XORKeyStream(decrypted, encryptedData)

	// Decrypt validation tag
	stream = cipher.NewCFBDecrypter(block, iv)
	decryptedTag := make([]byte, 4)
	stream.XORKeyStream(decryptedTag, encryptedTag)

	// Verify the validation tag
	if string(decryptedTag) != "GOCR" {
		return "", errors.New("decryption failed: incorrect password")
	}

	return string(decrypted), nil
}

// encryptFileNameV2 encrypts a filename using AES-256-GCM
func encryptFileNameV2(filename string, passwordHash string) (string, error) {
	key, err := hex.DecodeString(passwordHash)
	if err != nil || len(key) < 16 {
		return "", errors.New("invalid key")
	}
	if len(key) > 32 {
		key = key[:32]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, nonce, []byte(filename), nil)
	// Format: [0x02][nonce][ciphertext+GCM tag]
	combined := append([]byte{fileNameV2Magic}, nonce...)
	combined = append(combined, ciphertext...)
	return hex.EncodeToString(combined), nil
}

// decryptFileNameV2 decrypts a filename using AES-256-GCM
func decryptFileNameV2(encryptedHex string, passwordHash string) (string, error) {
	data, err := hex.DecodeString(encryptedHex)
	if err != nil {
		return "", err
	}
	key, err := hex.DecodeString(passwordHash)
	if err != nil || len(key) < 16 {
		return "", errors.New("invalid key")
	}
	if len(key) > 32 {
		key = key[:32]
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	minSize := 1 + nonceSize + gcm.Overhead()
	if len(data) < minSize {
		return "", errors.New("encrypted filename too short")
	}
	nonce := data[1 : 1+nonceSize]
	ciphertext := data[1+nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("decryption failed: incorrect password")
	}
	return string(plaintext), nil
}

// encryptFileName encrypts a filename using v2 (AES-GCM) format
func encryptFileName(filename string, passwordHash string) (string, error) {
	maxBaseLength := maxFileNameBytes

	if len(filename) > maxBaseLength {
		ext := filepath.Ext(filename)
		baseName := filename[:len(filename)-len(ext)]

		hasher := sha256.New()
		hasher.Write([]byte(filename))
		hashStr := hex.EncodeToString(hasher.Sum(nil))[:8]

		availableLength := maxBaseLength - len(hashStr) - len(ext) - 1
		if availableLength < 10 {
			// Extension is too long to keep; drop it so the name still fits
			ext = ""
			baseName = filename
			availableLength = maxBaseLength - len(hashStr) - 1
		}

		baseName = truncateUTF8(baseName, availableLength)

		originalLength := len(filename)
		filename = baseName + "_" + hashStr + ext
		log.Printf("Trimmed long filename from %d to %d bytes", originalLength, len(filename))
	}

	return encryptFileNameV2(filename, passwordHash)
}

// truncateUTF8 cuts s to at most maxBytes without splitting a multi-byte character
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	s = s[:maxBytes]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// decryptFileName decrypts a filename, detecting v1 or v2 format
func decryptFileName(encryptedHex string, passwordHash string) (string, error) {
	data, err := hex.DecodeString(encryptedHex)
	if err != nil {
		return "", err
	}
	if len(data) > 0 && data[0] == fileNameV2Magic {
		return decryptFileNameV2(encryptedHex, passwordHash)
	}
	return decryptFileNameV1(encryptedHex, passwordHash)
}

// encryptAndSaveFileV1 encrypts and saves a file using v1 format (legacy)
func encryptAndSaveFileV1(data []byte, path string, passwordHash string) error {
	block, err := createAESCipher(passwordHash)
	if err != nil {
		return err
	}

	// Create initialization vector
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return err
	}

	// Create the file
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// Write IV to the beginning of the file
	if _, err := f.Write(iv); err != nil {
		return err
	}

	// Encrypt the data
	stream := cipher.NewCFBEncrypter(block, iv)
	encrypted := make([]byte, len(data))
	stream.XORKeyStream(encrypted, data)

	// Create HMAC for authenticated encryption
	h := hmac.New(sha256.New, []byte(passwordHash))
	h.Write(encrypted) // Add the encrypted data to HMAC
	mac := h.Sum(nil)

	// Write the HMAC size and value
	macSize := make([]byte, 8)
	// Store the MAC size (which is fixed anyway, but for completeness)
	macSize[0] = byte(len(mac))
	if _, err := f.Write(macSize); err != nil {
		return err
	}
	if _, err := f.Write(mac); err != nil {
		return err
	}

	// Write the encrypted data
	if _, err := f.Write(encrypted); err != nil {
		return err
	}

	return nil
}

// encryptAndSaveFileStreamV1 encrypts and saves a file using streaming (for large files) - legacy v1 format
func encryptAndSaveFileStreamV1(reader io.Reader, path string, passwordHash string) error {
	if reader == nil {
		return errors.New("reader cannot be nil")
	}

	block, err := createAESCipher(passwordHash)
	if err != nil {
		return err
	}

	// Create initialization vector
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return err
	}

	// Create the file
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// Write IV to the beginning of the file
	if _, err := f.Write(iv); err != nil {
		return err
	}

	// Create encryption stream
	stream := cipher.NewCFBEncrypter(block, iv)

	// We need to buffer encrypted data for HMAC calculation
	// Use a buffer to hold encrypted data before writing HMAC
	var encryptedBuffer bytes.Buffer
	encryptionWriter := &cipherWriteWriter{
		stream: stream,
		writer: &encryptedBuffer,
	}

	// Buffer size for reading from input
	buf := make([]byte, 32*1024) // 32KB buffer

	// Read, encrypt, and buffer the data
	_, err = io.CopyBuffer(encryptionWriter, reader, buf)
	if err != nil {
		return err
	}

	// Create HMAC for authenticated encryption
	h := hmac.New(sha256.New, []byte(passwordHash))
	h.Write(encryptedBuffer.Bytes()) // Add the encrypted data to HMAC
	mac := h.Sum(nil)

	// Write the HMAC size and value
	macSize := make([]byte, 8)
	macSize[0] = byte(len(mac))
	if _, err := f.Write(macSize); err != nil {
		return err
	}
	if _, err := f.Write(mac); err != nil {
		return err
	}

	// Write the encrypted data
	if _, err := f.Write(encryptedBuffer.Bytes()); err != nil {
		return err
	}

	return nil
}

// encryptAndSaveFileV2 encrypts data using v2 format: [0x02][IV][HMAC(IV+ciphertext)][ciphertext]
func encryptAndSaveFileV2(data []byte, path string, passwordHash string) error {
	key, err := hex.DecodeString(passwordHash)
	if err != nil {
		return err
	}
	if len(key) > 32 {
		key = key[:32]
	} else if len(key) < 32 {
		padded := make([]byte, 32)
		copy(padded, key)
		key = padded
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	stream := cipher.NewCFBEncrypter(block, iv)
	ciphertext := make([]byte, len(data))
	stream.XORKeyStream(ciphertext, data)

	// HMAC includes IV to prevent IV tampering
	h := hmac.New(sha256.New, key)
	h.Write(iv)
	h.Write(ciphertext)
	mac := h.Sum(nil) // 32 bytes

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := f.Write([]byte{fileFormatV2Magic}); err != nil {
		return err
	}
	if _, err := f.Write(iv); err != nil {
		return err
	}
	if _, err := f.Write(mac); err != nil {
		return err
	}
	if _, err := f.Write(ciphertext); err != nil {
		return err
	}
	return nil
}

// encryptAndSaveFileStreamV2 encrypts a stream using v2 format
func encryptAndSaveFileStreamV2(reader io.Reader, path string, passwordHash string) error {
	if reader == nil {
		return errors.New("reader cannot be nil")
	}

	key, err := hex.DecodeString(passwordHash)
	if err != nil {
		return err
	}
	if len(key) > 32 {
		key = key[:32]
	} else if len(key) < 32 {
		padded := make([]byte, 32)
		copy(padded, key)
		key = padded
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	stream := cipher.NewCFBEncrypter(block, iv)

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	// Write header: magic + IV + placeholder HMAC (will be overwritten after streaming)
	if _, err := f.Write([]byte{fileFormatV2Magic}); err != nil {
		return err
	}
	if _, err := f.Write(iv); err != nil {
		return err
	}
	macPlaceholder := make([]byte, 32)
	if _, err := f.Write(macPlaceholder); err != nil {
		return err
	}

	// Stream: encrypt input → write to file AND compute HMAC on the fly
	// HMAC covers IV + ciphertext (same as v2 format)
	h := hmac.New(sha256.New, key)
	h.Write(iv)

	plainBuf := make([]byte, 32*1024)
	encBuf := make([]byte, 32*1024)
	for {
		n, readErr := reader.Read(plainBuf)
		if n > 0 {
			stream.XORKeyStream(encBuf[:n], plainBuf[:n])
			h.Write(encBuf[:n])
			if _, err := f.Write(encBuf[:n]); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return readErr
		}
	}

	// Seek back to HMAC position (1 magic + 16 IV = offset 17) and write real HMAC
	mac := h.Sum(nil)
	if _, err := f.Seek(1+aes.BlockSize, io.SeekStart); err != nil {
		return err
	}
	if _, err := f.Write(mac); err != nil {
		return err
	}
	return nil
}

// decryptFileV2 decrypts a v2 format file
func decryptFileV2(path string, passwordHash string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Skip version byte (already verified by caller)
	versionBuf := make([]byte, 1)
	if _, err := io.ReadFull(f, versionBuf); err != nil {
		return nil, fmt.Errorf("file corrupted: %v", err)
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(f, iv); err != nil {
		return nil, fmt.Errorf("file corrupted (IV): %v", err)
	}

	mac := make([]byte, 32)
	if _, err := io.ReadFull(f, mac); err != nil {
		return nil, fmt.Errorf("file corrupted (HMAC): %v", err)
	}

	fileInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	ciphertextSize := fileInfo.Size() - fileV2Overhead
	if ciphertextSize <= 0 {
		return nil, errors.New("file corrupted: no encrypted data")
	}

	ciphertext := make([]byte, ciphertextSize)
	if _, err := io.ReadFull(f, ciphertext); err != nil {
		return nil, fmt.Errorf("file corrupted (data): %v", err)
	}

	key, err := hex.DecodeString(passwordHash)
	if err != nil {
		return nil, err
	}
	if len(key) > 32 {
		key = key[:32]
	} else if len(key) < 32 {
		padded := make([]byte, 32)
		copy(padded, key)
		key = padded
	}

	h := hmac.New(sha256.New, key)
	h.Write(iv)
	h.Write(ciphertext)
	expectedMAC := h.Sum(nil)
	if !hmac.Equal(mac, expectedMAC) {
		return nil, errors.New("decryption failed: incorrect password or tampered file")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	streamDec := cipher.NewCFBDecrypter(block, iv)
	decrypted := make([]byte, len(ciphertext))
	streamDec.XORKeyStream(decrypted, ciphertext)
	return decrypted, nil
}

// streamDecryptedFileV2 streams a portion of a v2 format decrypted file
func streamDecryptedFileV2(w io.Writer, filePath, passwordHash string, start, end int64) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	// Skip version byte
	versionBuf := make([]byte, 1)
	if _, err := io.ReadFull(f, versionBuf); err != nil {
		return fmt.Errorf("file corrupted: %v", err)
	}

	// Read IV
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(f, iv); err != nil {
		return fmt.Errorf("file corrupted (IV): %v", err)
	}

	// Read HMAC (32 bytes, fixed in v2)
	mac := make([]byte, 32)
	if _, err := io.ReadFull(f, mac); err != nil {
		return fmt.Errorf("file corrupted (HMAC): %v", err)
	}

	key, err := hex.DecodeString(passwordHash)
	if err != nil {
		return err
	}
	if len(key) > 32 {
		key = key[:32]
	} else if len(key) < 32 {
		padded := make([]byte, 32)
		copy(padded, key)
		key = padded
	}

	fileInfo, err := f.Stat()
	if err != nil {
		return err
	}
	encryptedSize := fileInfo.Size() - fileV2Overhead
	if encryptedSize <= 0 {
		return fmt.Errorf("file corrupted: no encrypted data")
	}

	// PASS 1: Streaming HMAC verification (includes IV)
	chunkSize := int64(64 * 1024)
	h := hmac.New(sha256.New, key)
	h.Write(iv) // IV is part of MAC in v2
	chunk := make([]byte, chunkSize)
	bytesRemaining := encryptedSize

	for bytesRemaining > 0 {
		bytesToRead := chunkSize
		if bytesRemaining < chunkSize {
			bytesToRead = bytesRemaining
		}
		n, err := io.ReadFull(f, chunk[:bytesToRead])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fmt.Errorf("file corrupted (read error during HMAC verification): %v", err)
		}
		h.Write(chunk[:n])
		bytesRemaining -= int64(n)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}

	expectedMAC := h.Sum(nil)
	if !hmac.Equal(mac, expectedMAC) {
		return fmt.Errorf("decryption failed: incorrect password or tampered file")
	}

	// PASS 2: Seek back to ciphertext start and decrypt requested range
	_, err = f.Seek(fileV2Overhead, io.SeekStart)
	if err != nil {
		return fmt.Errorf("failed to seek in file: %v", err)
	}

	endByte := end + 1
	if endByte > encryptedSize {
		endByte = encryptedSize
	}

	encryptedData := make([]byte, endByte)
	bytesRead := int64(0)
	for bytesRead < endByte {
		bytesToRead := chunkSize
		if remaining := endByte - bytesRead; remaining < chunkSize {
			bytesToRead = remaining
		}
		n, err := io.ReadFull(f, encryptedData[bytesRead:bytesRead+bytesToRead])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fmt.Errorf("file corrupted (read error during data extraction): %v", err)
		}
		bytesRead += int64(n)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	streamDec := cipher.NewCFBDecrypter(block, iv)
	decryptedData := make([]byte, endByte)
	streamDec.XORKeyStream(decryptedData, encryptedData[:endByte])

	rangeData := decryptedData[start:endByte]
	_, err = w.Write(rangeData)
	return err
}

// encryptAndSaveFile encrypts and saves a file (dispatches to v2)
func encryptAndSaveFile(data []byte, path string, passwordHash string) error {
	return encryptAndSaveFileV2(data, path, passwordHash)
}

// encryptAndSaveFileStream encrypts and saves a file using streaming (dispatches to v2)
func encryptAndSaveFileStream(reader io.Reader, path string, passwordHash string) error {
	return encryptAndSaveFileStreamV2(reader, path, passwordHash)
}

// decryptFile decrypts a file, detecting v1 or v2 format
func decryptFile(path string, passwordHash string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	versionBuf := make([]byte, 1)
	_, err = f.Read(versionBuf)
	f.Close()
	if err != nil {
		return nil, fmt.Errorf("file corrupted: %v", err)
	}
	if versionBuf[0] == fileFormatV2Magic {
		return decryptFileV2(path, passwordHash)
	}
	return decryptFileV1(path, passwordHash)
}

// streamDecryptedFile streams a portion of a decrypted file, detecting v1 or v2 format
func streamDecryptedFile(w io.Writer, filePath, passwordHash string, start, end int64) error {
	// Detect format
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	versionBuf := make([]byte, 1)
	_, readErr := f.Read(versionBuf)
	f.Close()
	if readErr != nil {
		return fmt.Errorf("file corrupted: %v", readErr)
	}

	if versionBuf[0] == fileFormatV2Magic {
		return streamDecryptedFileV2(w, filePath, passwordHash, start, end)
	}
	return streamDecryptedFileV1(w, filePath, passwordHash, start, end)
}

// cipherWriteWriter is a writer that encrypts data as it writes
type cipherWriteWriter struct {
	stream cipher.Stream
	writer io.Writer
}

func (w *cipherWriteWriter) Write(data []byte) (int, error) {
	encrypted := make([]byte, len(data))
	w.stream.XORKeyStream(encrypted, data)
	n, err := w.writer.Write(encrypted)
	if err != nil {
		return n, err
	}
	return len(data), nil // Return original data length, not encrypted length
}

// decryptFileV1 decrypts a v1 format file (legacy)
func decryptFileV1(path string, passwordHash string) ([]byte, error) {
	// Open the encrypted file
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read the IV
	iv := make([]byte, aes.BlockSize)
	if _, err := io.ReadFull(f, iv); err != nil {
		return nil, fmt.Errorf("file is corrupted or too small: %v", err)
	}

	// Read the HMAC size
	macSizeBuf := make([]byte, 8)
	if _, err := io.ReadFull(f, macSizeBuf); err != nil {
		return nil, fmt.Errorf("file is corrupted (missing HMAC size): %v", err)
	}
	macSize := int(macSizeBuf[0])
	if macSize <= 0 || macSize > 64 { // Sanity check
		return nil, fmt.Errorf("file has invalid MAC size: %d", macSize)
	}

	// Read the HMAC
	mac := make([]byte, macSize)
	if _, err := io.ReadFull(f, mac); err != nil {
		return nil, fmt.Errorf("file is corrupted (missing HMAC): %v", err)
	}

	// Read the rest of the file (encrypted data)
	fileInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	encryptedSize := fileInfo.Size() - int64(aes.BlockSize) - 8 - int64(macSize)
	if encryptedSize <= 0 {
		return nil, errors.New("file is corrupted (no encrypted data)")
	}

	encryptedData := make([]byte, encryptedSize)
	if _, err := io.ReadFull(f, encryptedData); err != nil {
		return nil, fmt.Errorf("file is corrupted (missing encrypted data): %v", err)
	}

	// Verify HMAC to detect wrong password
	h := hmac.New(sha256.New, []byte(passwordHash))
	h.Write(encryptedData)
	expectedMAC := h.Sum(nil)
	if !hmac.Equal(mac, expectedMAC) {
		return nil, errors.New("decryption failed: incorrect password or tampered file")
	}

	// Decrypt the data
	block, err := createAESCipher(passwordHash)
	if err != nil {
		return nil, err
	}

	stream := cipher.NewCFBDecrypter(block, iv)
	decrypted := make([]byte, len(encryptedData))
	stream.XORKeyStream(decrypted, encryptedData)

	return decrypted, nil
}
