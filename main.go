package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alexhokl/auth-server/api"
	"github.com/alexhokl/auth-server/db"
	"github.com/alexhokl/auth-server/jwthelper"
	authserver "github.com/alexhokl/auth-server/server"
	"github.com/alexhokl/helper/cli"
	"github.com/alexhokl/helper/database"
	"github.com/alexhokl/helper/iohelper"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/viper"
)

//	@title			Auth Server API
//	@version		0.0.1
//	@description	This API provides authentication and authorization services.

const defaultPort = 8080

func main() {
	setDefaultSettings()

	// create a context which its Done channel will be closed when
	// the program receives a SIGINT or SIGTERM signal
	// or when stop function is called
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	// applies logger to both slog and log
	slog.SetDefault(logger)

	cli.ConfigureViper("", "auth", true, "auth")

	isDebug := !viper.GetBool("release")

	connectionStringFilePath := viper.GetString("database_connection_string_file_path")

	dialector, err := database.GetDatabaseDailector(connectionStringFilePath)
	if err != nil {
		slog.Error(
			"Unable to get database dailector",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}

	dbConn, err := database.GetDatabaseConnection(dialector)
	if err != nil {
		slog.Error(
			"Unable to connect to database",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}
	slog.Info("Database connection established")
	if err := db.Migrate(dbConn); err != nil {
		slog.Error(
			"Unable to migrate database",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}
	slog.Info("Database migration completed")

	ok, err := db.HasUsers(dbConn)
	if err != nil {
		slog.Error(
			"Unable to check if there are any existing users",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}
	if ok {
		slog.Info("Skipping user import as database has existing users")
	} else {
		importFilename := viper.GetString("seed_users_file_path")
		if importFilename == "" {
			slog.Error(
				"Unable to import seed users as file path is not set",
			)
			os.Exit(1)
		}
		seedUsers, seedRoles, err := api.GetSeedUsers(importFilename)
		if err != nil {
			slog.Error(
				"Unable to read seed users",
				slog.String("error", err.Error()),
			)
			os.Exit(1)
		}
		for _, r := range seedRoles {
			if err := db.CreateRole(dbConn, &r); err != nil {
				slog.Error(
					"Unable to create role",
					slog.String("error", err.Error()),
					slog.String("name", r.Name),
				)
				os.Exit(1)
			}
		}
		for _, u := range seedUsers {
			if err := db.CreateUser(dbConn, &u); err != nil {
				slog.Error(
					"Unable to create user",
					slog.String("error", err.Error()),
					slog.String("email", u.Email),
				)
				os.Exit(1)
			}
		}
	}

	ecdsaPrivateKey, err := jwthelper.LoadEcdsaPrivateKey(
		viper.GetString("private_key_path"),
		viper.GetString("private_key_password_file_path"),
	)
	if err != nil {
		slog.Error(
			"Unable to load private key",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}
	slog.Info("Private key loaded")
	jwtGenerator := jwthelper.NewEcKeyJWTGenerator(
		viper.GetString("key_id"),
		ecdsaPrivateKey,
		jwt.SigningMethodES256,
	)

	redisServer := viper.GetString("redis_host")
	redisPasswordFilePath := viper.GetString("redis_password_file_path")
	redisPassword, err := iohelper.ReadFirstLineFromFile(redisPasswordFilePath)
	if err != nil {
		slog.Error(
			"Unable to read Redis password from file",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}

	fidoService, err := getFidoService(
		viper.GetString("domain"),
		viper.GetString("application_name"),
		isDebug,
	)
	if err != nil {
		slog.Error(
			"Unable to create FIDO service",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}

	router, err := authserver.GetRouter(
		dialector,
		jwtGenerator,
		jwtGenerator,
		ecdsaPrivateKey,
		fidoService,
		authserver.RouterConfig{
			RedisHost:                  redisServer,
			RedisPassword:              redisPassword,
			RedisTokenDatabaseName:     viper.GetString("redis_token_db"),
			RedisSessionDatabaseName:   viper.GetString("redis_session_db"),
			RedisRateLimitDatabaseName: viper.GetString("redis_rate_limit_db"),
			TrustedProxies:             viper.GetStringSlice("trusted_proxies"),
			SignInMaxFailuresPerEmail:  viper.GetInt("signin_max_failures_per_email"),
			SignInMaxFailuresPerIP:     viper.GetInt("signin_max_failures_per_ip"),
			SignInFailureWindow:        viper.GetDuration("signin_failure_window"),
			EnforcePKCE:                viper.GetBool("enforce_pkce"),
			EnableFrontendEndpoints:    viper.GetBool("frontend_endpoints"),
			EnableOIDC:                 viper.GetBool("enable_oidc"),
			ExpirationPeriod:           viper.GetInt64("expiration_period"),
			Domain:                     viper.GetString("domain"),
			SessionCookieName:          viper.GetString("session_cookie_name"),
			KeyID:                      viper.GetString("key_id"),
			SignUpRedirect:             viper.GetString("signup_redirect"),
			ChangePasswordRedirect:     viper.GetString("change_password_redirect"),
			Mail: authserver.MailConfig{
				ResendAPIKey:           viper.GetString("resend_api_key"),
				From:                   viper.GetString("mail_from"),
				FromName:               viper.GetString("mail_from_name"),
				ConfirmationSubject:    viper.GetString("confirmation_mail_subject"),
				PasswordChangedSubject: viper.GetString("password_changed_mail_subject"),
				PasswordResetSubject:   viper.GetString("password_reset_mail_subject"),
			},
		},
	)
	if err != nil {
		slog.Error(
			"Unable to create router",
			slog.String("error", err.Error()),
		)
		os.Exit(1)
	}

	httpServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", viper.GetInt("port")),
		Handler:           router,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("Unable to start server", slog.String("error", err.Error()))
		}
	}()

	<-ctx.Done()

	stop()
	slog.Info("shutting down gracefully, press Ctrl+C again to force")

	ctx, cancel := context.WithTimeout(context.Background(), viper.GetDuration("shutdown_timeout"))
	defer cancel()

	// tries to shut down the server gracefully
	if err := httpServer.Shutdown(ctx); err != nil {
		slog.Error("Server forced to shutdown: ", slog.String("error", err.Error()))
	}

	slog.Info("Server exiting")
}

func setDefaultSettings() {
	viper.SetDefault("port", defaultPort)
	viper.SetDefault("shutdown_timeout", 5*time.Second)
	viper.SetDefault("enforce_pkce", true)
	viper.SetDefault("signup_redirect", api.DefaultSignUpRedirect)
	viper.SetDefault("change_password_redirect", api.DefaultChangePasswordRedirect)
	viper.SetDefault("redis_rate_limit_db", "auth-rate-limit")
	viper.SetDefault("trusted_proxies", []string{"127.0.0.1", "::1"})
	viper.SetDefault("signin_max_failures_per_email", 5)
	viper.SetDefault("signin_max_failures_per_ip", 20)
	viper.SetDefault("signin_failure_window", 15*time.Minute)
}

func getFidoService(domain string, displayName string, isDebug bool) (*api.FidoService, error) {
	config := &webauthn.Config{
		Debug:         isDebug,
		RPDisplayName: displayName,
		RPID:          domain,
		RPOrigins: []string{
			fmt.Sprintf("https://%s", domain),
			fmt.Sprintf("http://%s:%d", domain, viper.GetInt("port")),
		},
		// attestation is not verified against a metadata service, and synced
		// passkeys do not provide one
		// see https://www.w3.org/TR/webauthn/#enum-attestation-convey
		AttestationPreference: protocol.PreferNoAttestation,
		// see https://www.w3.org/TR/webauthn/#dictionary-authenticatorSelection
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// AuthenticatorAttachment is left unset so that both platform
			// authenticators (passkeys) and security keys can be registered
			// see https://www.w3.org/TR/webauthn/#enum-attachment
			// credentials are discoverable where the authenticator supports
			// it so that they can be used without an email address first
			// see https://www.w3.org/TR/webauthn/#enum-residentKeyRequirement
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			// see https://www.w3.org/TR/webauthn/#enumdef-userverificationrequirement
			UserVerification: protocol.VerificationRequired,
		},
	}
	w, err := webauthn.New(config)
	if err != nil {
		return nil, err
	}

	return &api.FidoService{
		W: w,
	}, nil
}
