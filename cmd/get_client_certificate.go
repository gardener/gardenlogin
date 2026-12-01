/*
SPDX-FileCopyrightText: Contributors to the Gardener project

SPDX-License-Identifier: Apache-2.0
*/

package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	authenticationv1alpha1 "github.com/gardener/gardener/pkg/apis/authentication/v1alpha1"
	gardenscheme "github.com/gardener/gardener/pkg/client/core/clientset/versioned/scheme"
	"github.com/mitchellh/go-homedir"
	"github.com/spf13/cobra"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	clientauthenticationv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
	clientauthenticationv1beta1 "k8s.io/client-go/pkg/apis/clientauthentication/v1beta1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/auth/exec"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/klog/v2"
	"k8s.io/utils/ptr"

	"github.com/gardener/gardenlogin/internal/certificatecache"
	"github.com/gardener/gardenlogin/internal/certificatecache/store"
	"github.com/gardener/gardenlogin/internal/cmd/util"
)

const (
	execInfoEnv = "KUBERNETES_EXEC_INFO"

	accessLevelAuto   = "auto"
	accessLevelAdmin  = "admin"
	accessLevelViewer = "viewer"
)

// insecureAllowArgumentOnly can be set to "true" at build time for debugging with:
// -ldflags "-X github.com/gardener/gardenlogin/cmd.insecureAllowArgumentOnly=true"
// This mode cannot verify kubectl's effective server, CA, proxy, or TLS settings.
var insecureAllowArgumentOnly = "false"

// IsInsecureArgumentOnlyAllowed returns true if insecure argument-only mode was enabled at build time.
func IsInsecureArgumentOnlyAllowed() bool {
	return insecureAllowArgumentOnly == "true"
}

var (
	ioStreams = util.IOStreams{
		In:     os.Stdin,
		Out:    os.Stdout,
		ErrOut: os.Stderr,
	}
	// getClientCertificateCmd represents the getClientCertificate command.
	getClientCertificateCmd *cobra.Command
)

type kubeconfigRequestStatus struct {
	kubeconfig          []byte
	expirationTimestamp metav1.Time
}

// ExecPluginConfig contains additional data which is needed for the
// gardenlogin plugin to authenticate against the shoot cluster.
type ExecPluginConfig struct {
	// ShootRef references the shoot cluster
	ShootRef ShootRef `json:"shootRef"`
	// GardenClusterIdentity is the cluster identity of the garden cluster.
	// See cluster-identity ConfigMap in kube-system namespace of the garden cluster
	GardenClusterIdentity string `json:"gardenClusterIdentity"`
}

// ShootRef references the shoot cluster by namespace and name.
type ShootRef struct {
	// Namespace is the namespace of the shoot cluster
	Namespace string `json:"namespace"`
	// Namespace is the name of the shoot cluster
	Name string `json:"name"`
}

// GetClientCertificateOptions has the data required to perform the getClientCertificate operation.
type GetClientCertificateOptions struct {
	// IOStreams provides the standard names for iostreams
	IOStreams util.IOStreams
	// CertificateCacheStore is the store for accessing the certificatecache.CertificateSet items
	CertificateCacheStore store.Interface

	// Clock provides the current time
	Clock util.Clock

	// GroupVersion determines the version for the output ExecCredential
	GroupVersion schema.GroupVersion

	// Common user flags

	// ShootCluster holds the data of the shoot kubernetes cluster.
	// The Server and CertificateAuthorityData must match what is returned in the kubeconfig of the "shoots/adminkubeconfig" subresource.
	ShootCluster *clientauthenticationv1.Cluster
	// ShootRef references the shoot cluster for which the client certificate credentials should be obtained
	ShootRef ShootRef

	// GardenClusterIdentity is the cluster identity of the garden cluster.
	// See cluster-identity ConfigMap in kube-system namespace of the garden cluster
	GardenClusterIdentity string

	// REST Client for the garden cluster
	GardenCoreV1Beta1RESTClient rest.Interface

	// CertificateCacheDir is the directory of the certificate cache
	CertificateCacheDir string

	// KubeconfigExpirationSeconds defines the validity duration of the requested credential
	KubeconfigExpirationSeconds int64

	// AccessLevel specifies the user access level for the requested credential
	AccessLevel string
}

func init() {
	ctx := context.Background()
	logger := klog.FromContext(ctx)

	dir, err := homedir.Dir()
	if err != nil {
		logger.Error(err, "could not determine home directory")
	}

	f := util.NewFactory(dir)

	getClientCertificateCmd = NewCmdGetClientCertificate(f, ioStreams)

	rootCmd.AddCommand(getClientCertificateCmd)
}

// NewGetClientCertificateOptions returns the options to perform the get-client-certificate command.
func NewGetClientCertificateOptions(ioStreams util.IOStreams) *GetClientCertificateOptions {
	return &GetClientCertificateOptions{
		IOStreams: ioStreams,
	}
}

const (
	flagGardenClusterIdentity = "garden-cluster-identity"
	flagName                  = "name"
	flagNamespace             = "namespace"
	flagCertificateCacheDir   = "certificate-cache-dir"
	flagExpirationSeconds     = "expiration-seconds"
	flagAccessLevel           = "access-level"
)

// NewCmdGetClientCertificate returns the get-client-certificate cobra.Command.
func NewCmdGetClientCertificate(f util.Factory, ioStreams util.IOStreams) *cobra.Command {
	o := NewGetClientCertificateOptions(ioStreams)
	cmd := &cobra.Command{
		Use:   "get-client-certificate",
		Short: "Returns the client-certificate. To be used as kubectl credential plugin. KUBERNETES_EXEC_INFO env var has to be set",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := o.Complete(f, cmd, args); err != nil {
				return fmt.Errorf("failed to complete command options: %w", err)
			}

			if err := o.Validate(); err != nil {
				return err
			}

			ctx := context.Background()

			return o.RunGetClientCertificate(ctx)
		},
	}

	cmd.Flags().StringVar(&o.ShootRef.Name, flagName, "", "Name of the shoot cluster")
	cmd.Flags().StringVar(&o.ShootRef.Namespace, flagNamespace, "", "Namespace of the shoot cluster")
	cmd.Flags().StringVar(&o.GardenClusterIdentity, flagGardenClusterIdentity, "", "Cluster identity of the garden cluster")
	cmd.Flags().StringVar(&o.CertificateCacheDir, flagCertificateCacheDir, filepath.Join(f.HomeDir(), ".kube", "cache", "gardenlogin"), "Directory of the certificate cache")
	cmd.Flags().Int64Var(&o.KubeconfigExpirationSeconds, flagExpirationSeconds, 900, "Validity duration of the requested credential")
	cmd.Flags().StringVar(&o.AccessLevel, flagAccessLevel, accessLevelAuto, `Defines the access level of the credential returned by the plugin. Can be "auto", "admin", or "viewer".
	"auto" - Attempts to obtain admin-level credentials. If unsuccessful, it defaults to viewer-level credentials.
	"admin" - Returns a credential with cluster-admin privileges.
	"viewer" - Returns a credential with read-only access to non-encrypted API resources.`)

	utilruntime.Must(cmd.RegisterFlagCompletionFunc(flagAccessLevel, func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return o.AllowedAccessLevels(), cobra.ShellCompDirectiveNoFileComp
	}))

	return cmd
}

// Complete adapts from the command line args to the data required.
func (o *GetClientCertificateOptions) Complete(f util.Factory, _ *cobra.Command, _ []string) error {
	obj, _, err := exec.LoadExecCredentialFromEnv()
	if err != nil {
		if !IsInsecureArgumentOnlyAllowed() || os.Getenv(execInfoEnv) != "" {
			return err
		}

		fmt.Fprintln(o.IOStreams.ErrOut, "WARNING: insecure argument-only mode is enabled; the server, certificate authorities, proxy, and TLS settings used by kubectl are not verified")
		o.GroupVersion = clientauthenticationv1beta1.SchemeGroupVersion
	} else {
		o.GroupVersion = obj.GetObjectKind().GroupVersionKind().GroupVersion()

		obj, err = scheme.Scheme.ConvertToVersion(obj, clientauthenticationv1.SchemeGroupVersion)
		if err != nil {
			return fmt.Errorf("cannot convert to %s: %w", clientauthenticationv1.SchemeGroupVersion, err)
		}

		v1ExecCredential, ok := obj.(*clientauthenticationv1.ExecCredential)
		if !ok {
			return errors.New("obj is not of type clientauthenticationv1.ExecCredential")
		}

		var extension ExecPluginConfig

		if v1ExecCredential.Spec.Cluster.Config.Raw != nil {
			if err := json.Unmarshal(v1ExecCredential.Spec.Cluster.Config.Raw, &extension); err != nil {
				return err
			}
		}

		o.ShootCluster = v1ExecCredential.Spec.Cluster

		if o.GardenClusterIdentity == "" {
			o.GardenClusterIdentity = extension.GardenClusterIdentity
		}

		if o.ShootRef.Name == "" {
			o.ShootRef.Name = extension.ShootRef.Name
		}

		if o.ShootRef.Namespace == "" {
			o.ShootRef.Namespace = extension.ShootRef.Namespace
		}
	}

	o.CertificateCacheStore = f.CertificateStore(o.CertificateCacheDir)

	if o.GardenClusterIdentity != "" {
		o.GardenCoreV1Beta1RESTClient, err = f.RESTClient(o.GardenClusterIdentity)
		if err != nil {
			return err
		}
	}

	if o.AccessLevel == "" {
		o.AccessLevel = accessLevelAuto
	}

	o.Clock = f.Clock()

	return nil
}

// Validate makes sure provided values for GetClientCertificateOptions are valid.
func (o *GetClientCertificateOptions) Validate() error {
	if o.ShootCluster == nil {
		if !IsInsecureArgumentOnlyAllowed() {
			return errors.New("cluster must be specified")
		}
	} else {
		if err := validateServer(o.ShootCluster.Server); err != nil {
			return err
		}

		if o.ShootCluster.InsecureSkipTLSVerify {
			return errors.New("skipping TLS verify is not allowed")
		}

		if o.ShootCluster.ProxyURL != "" {
			return errors.New("proxy URL is not allowed")
		}

		if o.ShootCluster.TLSServerName != "" {
			return errors.New("tls-server-name is not allowed")
		}

		if _, err := parseCertificateFingerprints(o.ShootCluster.CertificateAuthorityData); err != nil {
			return fmt.Errorf("invalid certificate authority data: %w", err)
		}
	}

	if len(o.ShootRef.Name) == 0 {
		return errors.New("name must be specified. Hint: update kubectl in case you are using a version older than v1.20.0")
	}

	if errs := apivalidation.NameIsDNSLabel(o.ShootRef.Name, false); len(errs) > 0 {
		return fmt.Errorf("invalid shoot name %q: %s", o.ShootRef.Name, strings.Join(errs, ", "))
	}

	if len(o.ShootRef.Namespace) == 0 {
		return errors.New("namespace must be specified")
	}

	if errs := apivalidation.ValidateNamespaceName(o.ShootRef.Namespace, false); len(errs) > 0 {
		return fmt.Errorf("invalid namespace %q: %s", o.ShootRef.Namespace, strings.Join(errs, ", "))
	}

	if err := ValidateGardenClusterIdentity(o.GardenClusterIdentity); err != nil {
		return err
	}

	if !slices.Contains(o.AllowedAccessLevels(), o.AccessLevel) {
		return fmt.Errorf("invalid access level: %s. Access level must be one of %v", o.AccessLevel, o.AllowedAccessLevels())
	}

	return nil
}

func validateServer(server string) error {
	if len(server) == 0 {
		return errors.New("server must be specified")
	}

	u, err := url.Parse(server)
	if err != nil {
		return fmt.Errorf("server must be a valid URL: %w", err)
	}

	if u.Scheme != "https" {
		return fmt.Errorf("server URL scheme must be https, got %q", u.Scheme)
	}

	if len(u.Host) == 0 {
		return errors.New("server URL host must not be empty")
	}

	return nil
}

// RunGetClientCertificate obtains the ExecCredential and writes it to the out stream.
func (o *GetClientCertificateOptions) RunGetClientCertificate(ctx context.Context) error {
	logger := klog.FromContext(ctx)

	server := ""
	caHash := ""

	if o.ShootCluster != nil {
		server = o.ShootCluster.Server

		fingerprints, err := parseCertificateFingerprints(o.ShootCluster.CertificateAuthorityData)
		if err != nil {
			return fmt.Errorf("failed to parse certificate authority data: %w", err)
		}

		caHash = hashFingerprints(fingerprints)
	}

	certificateCacheKey := certificatecache.Key{
		ShootServer:                   server,
		ShootCertificateAuthorityHash: caHash,
		ShootName:                     o.ShootRef.Name,
		ShootNamespace:                o.ShootRef.Namespace,
		GardenClusterIdentity:         o.GardenClusterIdentity,
		AccessLevel:                   o.AccessLevel,
	}

	cachedCertificateSet, err := o.CertificateCacheStore.FindByKey(certificateCacheKey)
	if err != nil {
		logger.V(4).Info("could not find a cached certificate", "error", err.Error())
	}

	v1ExecCredential, err := o.getExecCredential(ctx, certificateCacheKey, cachedCertificateSet)
	if err != nil {
		return fmt.Errorf("failed to get ExecCredential: %w", err)
	}

	execCredential, err := scheme.Scheme.ConvertToVersion(v1ExecCredential, o.GroupVersion)
	if err != nil {
		return fmt.Errorf("cannot convert to %s: %w", o.GroupVersion, err)
	}

	e := json.NewEncoder(o.IOStreams.Out)
	if err := e.Encode(execCredential); err != nil {
		return fmt.Errorf("could not write the ExecCredential: %w", err)
	}

	return nil
}

func (o *GetClientCertificateOptions) getExecCredential(ctx context.Context, certificateCacheKey certificatecache.Key, cachedCertificateSet *certificatecache.CertificateSet) (*clientauthenticationv1.ExecCredential, error) {
	logger := klog.FromContext(ctx)

	if cachedCertificateSet != nil {
		if err := ValidateClientCertificate(cachedCertificateSet.ClientCertificateData); err != nil {
			return nil, fmt.Errorf("invalid cached certificate: %w", err)
		}

		if err := ValidateClientKey(cachedCertificateSet.ClientKeyData); err != nil {
			return nil, fmt.Errorf("invalid cached client key: %w", err)
		}

		certPem, _ := pem.Decode(cachedCertificateSet.ClientCertificateData)
		if certPem == nil {
			return nil, errors.New("no PEM data found")
		}

		certificate, err := x509.ParseCertificate(certPem.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate from cache: %w", err)
		}

		now := o.Clock.Now()
		validNotBefore := now.After(certificate.NotBefore.UTC()) || now.Equal(certificate.NotBefore.UTC())
		validNotAfter := now.Before(certificate.NotAfter.UTC())

		if validNotBefore && validNotAfter {
			// Cache hits do not recheck the authoritative CA bundle. Credentials
			// remain reusable until certificate expiry, even if a CA is retired.
			logger.V(4).Info("valid certificate in cache")

			return &clientauthenticationv1.ExecCredential{
				TypeMeta: metav1.TypeMeta{
					APIVersion: clientauthenticationv1.SchemeGroupVersion.String(),
					Kind:       "ExecCredential",
				},
				Status: &clientauthenticationv1.ExecCredentialStatus{
					ExpirationTimestamp:   &metav1.Time{Time: certificate.NotAfter},
					ClientCertificateData: string(cachedCertificateSet.ClientCertificateData),
					ClientKeyData:         string(cachedCertificateSet.ClientKeyData),
				},
			}, nil
		}

		logger.V(4).Info("the cached certificate is expired")
	}

	kubeconfigRequest, err := o.createKubeconfigRequest(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to request kubeconfig with access level %s: %w", o.AccessLevel, err)
	}

	userConfig, err := authInfoFromKubeconfigForCluster(kubeconfigRequest.kubeconfig, o.ShootCluster)
	if err != nil {
		return nil, fmt.Errorf("could not find matching auth info from shoot kubeconfig for given cluster: %w", err)
	}

	if err := ValidateClientCertificate(userConfig.ClientCertificateData); err != nil {
		return nil, fmt.Errorf("invalid client certificate returned from garden cluster: %w", err)
	}

	if err := ValidateClientKey(userConfig.ClientKeyData); err != nil {
		return nil, fmt.Errorf("invalid client key returned from garden cluster: %w", err)
	}

	certificateSet := certificatecache.CertificateSet{
		ClientCertificateData: userConfig.ClientCertificateData,
		ClientKeyData:         userConfig.ClientKeyData,
	}
	if err := o.CertificateCacheStore.Save(certificateCacheKey, certificateSet); err != nil {
		return nil, err
	}

	return &clientauthenticationv1.ExecCredential{
		TypeMeta: metav1.TypeMeta{
			APIVersion: clientauthenticationv1.SchemeGroupVersion.String(),
			Kind:       "ExecCredential",
		},
		Status: &clientauthenticationv1.ExecCredentialStatus{
			ExpirationTimestamp:   &kubeconfigRequest.expirationTimestamp,
			ClientCertificateData: string(certificateSet.ClientCertificateData),
			ClientKeyData:         string(certificateSet.ClientKeyData),
		},
	}, nil
}

func (o *GetClientCertificateOptions) createKubeconfigRequest(ctx context.Context) (*kubeconfigRequestStatus, error) {
	logger := klog.FromContext(ctx)

	switch o.AccessLevel {
	case accessLevelAdmin:
		return createAdminKubeconfigRequest(
			ctx,
			o.GardenCoreV1Beta1RESTClient,
			o.ShootRef.Namespace,
			o.ShootRef.Name,
			o.KubeconfigExpirationSeconds,
			metav1.CreateOptions{},
		)
	case accessLevelViewer:
		return createViewerKubeconfigRequest(
			ctx,
			o.GardenCoreV1Beta1RESTClient,
			o.ShootRef.Namespace,
			o.ShootRef.Name,
			o.KubeconfigExpirationSeconds,
			metav1.CreateOptions{},
		)
	case accessLevelAuto:
		kubeconfigRequest, err := createAdminKubeconfigRequest(
			ctx,
			o.GardenCoreV1Beta1RESTClient,
			o.ShootRef.Namespace,
			o.ShootRef.Name,
			o.KubeconfigExpirationSeconds,
			metav1.CreateOptions{},
		)

		if apierrors.IsForbidden(err) {
			logger.V(4).Info("No permission to obtain admin kubeconfig. Falling back to obtaining viewer kubeconfig.", "error", err)

			kubeconfigRequest, err = createViewerKubeconfigRequest(
				ctx,
				o.GardenCoreV1Beta1RESTClient,
				o.ShootRef.Namespace,
				o.ShootRef.Name,
				o.KubeconfigExpirationSeconds,
				metav1.CreateOptions{},
			)
			if apierrors.IsForbidden(err) {
				return nil, fmt.Errorf("no permission to obtain either admin or viewer kubeconfig: %w", err)
			}
		}

		if err != nil {
			return nil, err
		}

		// Return the kubeconfigRequest which might be either admin or viewer type.
		return kubeconfigRequest, nil
	default:
		return nil, fmt.Errorf("invalid access level: %s", o.AccessLevel)
	}
}

// AllowedAccessLevels returns the allowed values for the access-level flag.
func (o *GetClientCertificateOptions) AllowedAccessLevels() []string {
	return []string{accessLevelAuto, accessLevelAdmin, accessLevelViewer}
}

func createAdminKubeconfigRequest(ctx context.Context, client rest.Interface, namespace string, shootName string, expirationSeconds int64, opts metav1.CreateOptions) (*kubeconfigRequestStatus, error) {
	adminKubeconfigRequest := &authenticationv1alpha1.AdminKubeconfigRequest{
		TypeMeta: metav1.TypeMeta{
			Kind:       "AdminKubeconfigRequest",
			APIVersion: authenticationv1alpha1.SchemeGroupVersion.String(),
		},
		Spec: authenticationv1alpha1.AdminKubeconfigRequestSpec{
			ExpirationSeconds: ptr.To(expirationSeconds),
		},
	}

	err := client.Post().
		Namespace(namespace).
		Resource("shoots").
		Name(shootName).
		SubResource("adminkubeconfig").
		VersionedParams(&opts, gardenscheme.ParameterCodec).
		Body(adminKubeconfigRequest).
		Do(ctx).
		Into(adminKubeconfigRequest)
	if err != nil {
		return nil, err
	}

	kubeconfigRequest := kubeconfigRequestStatus{
		kubeconfig:          adminKubeconfigRequest.Status.Kubeconfig,
		expirationTimestamp: adminKubeconfigRequest.Status.ExpirationTimestamp,
	}

	return &kubeconfigRequest, nil
}

func createViewerKubeconfigRequest(ctx context.Context, client rest.Interface, namespace string, shootName string, expirationSeconds int64, opts metav1.CreateOptions) (*kubeconfigRequestStatus, error) {
	viewerKubeconfigRequest := &authenticationv1alpha1.ViewerKubeconfigRequest{
		TypeMeta: metav1.TypeMeta{
			Kind:       "ViewerKubeconfigRequest",
			APIVersion: authenticationv1alpha1.SchemeGroupVersion.String(),
		},
		Spec: authenticationv1alpha1.ViewerKubeconfigRequestSpec{
			ExpirationSeconds: ptr.To(expirationSeconds),
		},
	}

	err := client.Post().
		Namespace(namespace).
		Resource("shoots").
		Name(shootName).
		SubResource("viewerkubeconfig").
		VersionedParams(&opts, gardenscheme.ParameterCodec).
		Body(viewerKubeconfigRequest).
		Do(ctx).
		Into(viewerKubeconfigRequest)
	if err != nil {
		return nil, err
	}

	kubeconfigRequest := kubeconfigRequestStatus{
		kubeconfig:          viewerKubeconfigRequest.Status.Kubeconfig,
		expirationTimestamp: viewerKubeconfigRequest.Status.ExpirationTimestamp,
	}

	return &kubeconfigRequest, nil
}

func authInfoFromKubeconfigForCluster(kubeconfig []byte, cluster *clientauthenticationv1.Cluster) (*api.AuthInfo, error) {
	shootClientConfig, err := clientcmd.NewClientConfigFromBytes(kubeconfig)
	if err != nil {
		return nil, err
	}

	config, err := shootClientConfig.RawConfig()
	if err != nil {
		return nil, err
	}

	clusterName, err := clusterNameFromConfigForCluster(config, cluster)
	if err != nil {
		return nil, err
	}

	userName, err := userNameFromConfigForClusterName(config, clusterName)
	if err != nil {
		return nil, err
	}

	return authInfoFromConfigForUserName(config, userName)
}

func clusterNameFromConfigForCluster(config api.Config, cluster *clientauthenticationv1.Cluster) (string, error) {
	if cluster == nil {
		context := config.Contexts[config.CurrentContext]
		if context == nil {
			return "", fmt.Errorf("no context found for current context %s", config.CurrentContext)
		}

		return context.Cluster, nil
	}

	configuredCAs, err := parseCertificateFingerprints(cluster.CertificateAuthorityData)
	if err != nil {
		return "", fmt.Errorf("invalid configured certificate authority data: %w", err)
	}

	serverMatched := false

	for name, c := range config.Clusters {
		if cluster.Server != c.Server {
			continue
		}

		serverMatched = true

		authoritativeCAs, err := parseCertificateFingerprints(c.CertificateAuthorityData)
		if err != nil {
			return "", fmt.Errorf("invalid authoritative certificate authority data for cluster %q: %w", name, err)
		}

		if isFingerprintSubset(configuredCAs, authoritativeCAs) {
			return name, nil
		}
	}

	if serverMatched {
		return "", fmt.Errorf("your kubeconfig’s CA certificates don’t match those currently listed by Gardener for this Shoot. Make sure you have the latest Shoot kubeconfig and try again")
	}

	return "", fmt.Errorf("no matching Shoot endpoint found for server %s. Check that you’re using the correct, up-to-date Shoot kubeconfig", cluster.Server)
}

func userNameFromConfigForClusterName(config api.Config, clusterName string) (string, error) {
	for _, c := range config.Contexts {
		if clusterName == c.Cluster {
			return c.AuthInfo, nil
		}
	}

	return "", fmt.Errorf("no matching context found for cluster name %s", clusterName)
}

func authInfoFromConfigForUserName(config api.Config, userName string) (*api.AuthInfo, error) {
	for user, a := range config.AuthInfos {
		if userName == user {
			return a, nil
		}
	}

	return nil, fmt.Errorf("no matching user config found for user name %s", userName)
}

var (
	// allowedCharsPattern checks if the string contains only alphanumeric characters, underscore or hyphen.
	allowedCharsPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	// startsAndEndsWithAlphanumericPattern checks if the string starts and ends with an alphanumeric character.
	startsAndEndsWithAlphanumericPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_-]*[a-zA-Z0-9])?$`)
)

// ValidateGardenClusterIdentity validates that a garden cluster identity follows the naming rules:
// 1. Must contain only alphanumeric characters, underscore or hyphen
// 2. Must start and end with an alphanumeric character.
func ValidateGardenClusterIdentity(identity string) error {
	if len(identity) == 0 {
		return errors.New("garden cluster identity must be specified")
	}

	if !allowedCharsPattern.MatchString(identity) {
		return errors.New("garden cluster identity must contain only alphanumeric characters, underscore or hyphen")
	}

	if !startsAndEndsWithAlphanumericPattern.MatchString(identity) {
		return errors.New("garden cluster identity must start and end with an alphanumeric character")
	}

	return nil
}

// ValidateClientCertificate ensures the client certificate:
// - is exactly one PEM block (no extra data before/after)
// - has no PEM headers
// - parses as a valid X.509 certificate.
func ValidateClientCertificate(certData []byte) error {
	if !bytes.HasPrefix(certData, []byte("-----BEGIN ")) {
		return errors.New("client certificate must start with a PEM BEGIN line")
	}

	block, rest := pem.Decode(certData)
	if block == nil {
		return errors.New("client certificate must be a valid PEM-encoded certificate")
	}

	if len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("client certificate must contain exactly one PEM block (unexpected data after END line)")
	}

	if len(block.Headers) != 0 {
		return errors.New("client certificate must not include PEM headers")
	}

	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		return fmt.Errorf("client certificate cannot be parsed as X.509 certificate: %w", err)
	}

	return nil
}

// ValidateClientKey ensures the client key:
// - is exactly one PEM block (no extra data before/after)
// - has no PEM headers
// - parses as a valid private key in PKCS#1 or PKCS#8 format.
func ValidateClientKey(keyData []byte) error {
	if !bytes.HasPrefix(keyData, []byte("-----BEGIN ")) {
		return errors.New("client key must start with a PEM BEGIN line")
	}

	block, rest := pem.Decode(keyData)
	if block == nil {
		return errors.New("client key must be a valid PEM-encoded key")
	}

	if len(bytes.TrimSpace(rest)) > 0 {
		return errors.New("client key must contain exactly one PEM block (unexpected data after END line)")
	}

	if len(block.Headers) != 0 {
		return errors.New("client key must not include PEM headers")
	}

	// Gardener uses "RSA PRIVATE KEY" for both PKCS#1 and PKCS#8
	if block.Type != "RSA PRIVATE KEY" {
		return fmt.Errorf("unexpected PEM block type %q, expected RSA PRIVATE KEY", block.Type)
	}

	// Try PKCS#1 first (current Gardener default)
	if _, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return nil
	}

	// Try PKCS#8 (Gardener supports this, just doesn't use it by default yet)
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return nil
	}

	return errors.New("client key is not a valid private key (tried PKCS#1 and PKCS#8 formats)")
}

type certificateFingerprint [sha256.Size]byte

func parseCertificateFingerprints(data []byte) (map[certificateFingerprint]struct{}, error) {
	remaining := bytes.TrimSpace(data)
	if len(remaining) == 0 {
		return nil, errors.New("certificate authority data must not be empty")
	}

	fingerprints := make(map[certificateFingerprint]struct{})

	for len(remaining) > 0 {
		if !bytes.HasPrefix(remaining, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, errors.New("certificate authority data must start with a CERTIFICATE PEM BEGIN line")
		}

		block, rest := pem.Decode(remaining)
		if block == nil {
			return nil, errors.New("failed to decode certificate authority PEM block")
		}

		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block type %q, expected CERTIFICATE", block.Type)
		}

		if len(block.Headers) != 0 {
			return nil, errors.New("certificate authority PEM block must not include headers")
		}

		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse certificate authority certificate: %w", err)
		}

		fingerprints[sha256.Sum256(certificate.Raw)] = struct{}{}
		remaining = bytes.TrimSpace(rest)
	}

	if len(fingerprints) == 0 {
		return nil, errors.New("no valid certificates found in certificate authority data")
	}

	return fingerprints, nil
}

func isFingerprintSubset(subset, set map[certificateFingerprint]struct{}) bool {
	if len(subset) == 0 {
		return false
	}

	for fp := range subset {
		if _, ok := set[fp]; !ok {
			return false
		}
	}

	return true
}

// hashFingerprints returns the SHA-256 hash of the sorted certificate fingerprints.
// if there are multiple certificates, their fingerprints are sorted before hashing to ensure a canonical order.
func hashFingerprints(fingerprints map[certificateFingerprint]struct{}) string {
	fps := make([]certificateFingerprint, 0, len(fingerprints))
	for fp := range fingerprints {
		fps = append(fps, fp)
	}

	slices.SortFunc(fps, func(a, b certificateFingerprint) int {
		return bytes.Compare(a[:], b[:])
	})

	hasher := sha256.New()
	for _, fp := range fps {
		hasher.Write(fp[:])
	}

	return hex.EncodeToString(hasher.Sum(nil))
}

// CertificateAuthorityHash returns the canonical SHA-256 digest of the CA certificate set.
func CertificateAuthorityHash(data []byte) (string, error) {
	fingerprints, err := parseCertificateFingerprints(data)
	if err != nil {
		return "", err
	}

	return hashFingerprints(fingerprints), nil
}

// ValidateCertificateAuthorityData ensures the CA certificate bundle is valid and contains only CERTIFICATE blocks without headers.
func ValidateCertificateAuthorityData(data []byte) error {
	_, err := parseCertificateFingerprints(data)
	return err
}
