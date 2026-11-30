/*
SPDX-FileCopyrightText: Contributors to the Gardener project

SPDX-License-Identifier: Apache-2.0
*/

package cmd_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	authenticationv1alpha1 "github.com/gardener/gardener/pkg/apis/authentication/v1alpha1"
	"github.com/gardener/gardener/pkg/utils/secrets"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/spf13/cobra"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	clientauthenticationv1 "k8s.io/client-go/pkg/apis/clientauthentication/v1"
	clientauthenticationv1beta1 "k8s.io/client-go/pkg/apis/clientauthentication/v1beta1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/rest/fake"

	c "github.com/gardener/gardenlogin/cmd"
	"github.com/gardener/gardenlogin/internal/certificatecache"
	"github.com/gardener/gardenlogin/internal/certificatecache/store"
	"github.com/gardener/gardenlogin/internal/cmd/util"
)

var _ = Describe("GetClientCertificate", func() {
	var (
		expirationTime time.Time

		ioStreams util.IOStreams
		errOut    *util.SafeBytesBuffer
		out       *util.SafeBytesBuffer

		shootCaData           []byte
		v1beta1ExecCredential clientauthenticationv1beta1.ExecCredential
		v1ExecCredential      clientauthenticationv1.ExecCredential
	)

	BeforeEach(func() {
		ioStreams, _, out, errOut = util.NewTestIOStreams()

		expirationTime = fakeNow().Add(10 * time.Minute)

		shootCaData = sharedCaCert.CertificatePEM

		epc := c.ExecPluginConfig{
			ShootRef: c.ShootRef{
				Namespace: "garden-myproject",
				Name:      "mycluster",
			},
			GardenClusterIdentity: "landscape-dev",
		}
		epcRaw, err := json.Marshal(epc)
		Expect(err).ToNot(HaveOccurred())

		v1beta1ExecCredential = clientauthenticationv1beta1.ExecCredential{
			TypeMeta: metav1.TypeMeta{
				Kind:       "ExecCredential",
				APIVersion: clientauthenticationv1beta1.SchemeGroupVersion.String(),
			},
			Spec: clientauthenticationv1beta1.ExecCredentialSpec{
				Cluster: &clientauthenticationv1beta1.Cluster{
					Server:                   "https://api.mycluster.myproject.foo",
					CertificateAuthorityData: shootCaData,
					Config: runtime.RawExtension{
						Raw: epcRaw,
					},
				},
			},
		}
		v1ExecCredential = clientauthenticationv1.ExecCredential{
			TypeMeta: metav1.TypeMeta{
				Kind:       "ExecCredential",
				APIVersion: clientauthenticationv1.SchemeGroupVersion.String(),
			},
			Spec: clientauthenticationv1.ExecCredentialSpec{
				Cluster: &clientauthenticationv1.Cluster{
					Server:                   "https://api.mycluster.myproject.foo",
					CertificateAuthorityData: shootCaData,
					Config: runtime.RawExtension{
						Raw: epcRaw,
					},
				},
			},
		}
	})

	Context("GetClientCertificateOptions Validation", func() {
		var (
			o          c.GetClientCertificateOptions
			gotErr     error
			wantErrStr string
		)

		BeforeEach(func() {
			// valid GetClientCertificateOptions
			o = c.GetClientCertificateOptions{
				ShootCluster: &clientauthenticationv1.Cluster{
					Server:                   "https://api.mycluster.myproject.foo",
					CertificateAuthorityData: shootCaData,
				},
				ShootRef: c.ShootRef{
					Namespace: "foo",
					Name:      "foo",
				},
				GardenClusterIdentity:       "foo",
				KubeconfigExpirationSeconds: 42,
				AccessLevel:                 "admin",
			}
			gotErr = nil
			wantErrStr = ""
		})

		AssertError := func() func() {
			return func() {
				Expect(gotErr).To(HaveOccurred())
				Expect(gotErr.Error()).To(Equal(wantErrStr))
			}
		}
		AssertSuccess := func() func() {
			return func() {
				Expect(gotErr).ToNot(HaveOccurred())
			}
		}

		Context("should not report an error on valid options", func() {
			BeforeEach(func() {
				gotErr = o.Validate()
				wantErrStr = ""
			})
			It("should not report an error on invalid options", AssertSuccess())

			Describe("when access level is set to viewer", func() {
				BeforeEach(func() {
					o.AccessLevel = "viewer"
					gotErr = o.Validate()
				})
				It("should not report an error", AssertSuccess())
			})
		})

		Context("should report an error on invalid options", func() {
			Describe("when name is not set", func() {
				BeforeEach(func() {
					o.ShootRef.Name = ""
					gotErr = o.Validate()
					wantErrStr = "name must be specified. Hint: update kubectl in case you are using a version older than v1.20.0"
				})
				It("should report an error", AssertError())
			})

			Describe("when name is not a valid DNS label", func() {
				BeforeEach(func() {
					o.ShootRef.Name = "Invalid_Name"
					gotErr = o.Validate()
				})
				It("should report an error", func() {
					Expect(gotErr).To(HaveOccurred())
					Expect(gotErr.Error()).To(ContainSubstring("invalid shoot name"))
				})
			})

			Describe("when namespace is not set", func() {
				BeforeEach(func() {
					o.ShootRef.Namespace = ""
					gotErr = o.Validate()
					wantErrStr = "namespace must be specified"
				})
				It("should report an error", AssertError())
			})

			Describe("when namespace is not a valid name", func() {
				BeforeEach(func() {
					o.ShootRef.Namespace = "Invalid_Namespace"
					gotErr = o.Validate()
				})
				It("should report an error", func() {
					Expect(gotErr).To(HaveOccurred())
					Expect(gotErr.Error()).To(ContainSubstring("invalid namespace"))
				})
			})

			Describe("when GardenClusterIdentity is not set", func() {
				BeforeEach(func() {
					o.GardenClusterIdentity = ""
					gotErr = o.Validate()
					wantErrStr = "garden cluster identity must be specified"
				})
				It("should report an error", AssertError())
			})

			Describe("when GardenClusterIdentity contains invalid characters", func() {
				BeforeEach(func() {
					o.GardenClusterIdentity = "landscape.dev"
					gotErr = o.Validate()
					wantErrStr = "garden cluster identity must contain only alphanumeric characters, underscore or hyphen"
				})
				It("should report an error", AssertError())
			})

			Describe("when GardenClusterIdentity does not start or end with an alphanumeric character", func() {
				BeforeEach(func() {
					o.GardenClusterIdentity = "-landscape-dev-"
					gotErr = o.Validate()
					wantErrStr = "garden cluster identity must start and end with an alphanumeric character"
				})
				It("should report an error", AssertError())
			})

			Context("cluster validation", func() {
				Describe("when cluster server is a valid https URL", func() {
					BeforeEach(func() {
						gotErr = o.Validate()
					})
					It("should not report an error", AssertSuccess())
				})

				Describe("when cluster server is an http URL", func() {
					BeforeEach(func() {
						o.ShootCluster.Server = "http://api.mycluster.myproject.foo"
						gotErr = o.Validate()
						wantErrStr = "server URL scheme must be https, got \"http\""
					})
					It("should report an error", AssertError())
				})

				Describe("when cluster is not set", func() {
					BeforeEach(func() {
						o.ShootCluster = nil
						gotErr = o.Validate()
						wantErrStr = "cluster must be specified"
					})

					Context("with argument-only enabled", func() {
						BeforeEach(func() {
							if !c.IsInsecureArgumentOnlyAllowed() {
								Skip("requires insecureAllowArgumentOnly=true")
							}
						})

						It("should not report an error", AssertSuccess())
					})

					Context("with argument-only disabled (default)", func() {
						BeforeEach(func() {
							if c.IsInsecureArgumentOnlyAllowed() {
								Skip("requires insecureAllowArgumentOnly=false")
							}
						})

						It("should report an error", AssertError())
					})
				})

				Describe("when cluster server is not set", func() {
					BeforeEach(func() {
						o.ShootCluster.Server = ""
						gotErr = o.Validate()
						wantErrStr = "server must be specified"
					})
					It("should report an error", AssertError())
				})

				Describe("when cluster server is not a valid URL", func() {
					BeforeEach(func() {
						o.ShootCluster.Server = "://invalid-url"
						gotErr = o.Validate()
					})
					It("should report an error", func() {
						Expect(gotErr).To(HaveOccurred())
						Expect(gotErr.Error()).To(ContainSubstring("server must be a valid URL"))
					})
				})

				Describe("when cluster server has unsupported scheme", func() {
					BeforeEach(func() {
						o.ShootCluster.Server = "ftp://example.com"
						gotErr = o.Validate()
						wantErrStr = "server URL scheme must be https, got \"ftp\""
					})
					It("should report an error", AssertError())
				})

				Describe("when cluster server has no host", func() {
					BeforeEach(func() {
						o.ShootCluster.Server = "https://"
						gotErr = o.Validate()
						wantErrStr = "server URL host must not be empty"
					})
					It("should report an error", AssertError())
				})

				Describe("when proxy URL is specified", func() {
					BeforeEach(func() {
						o.ShootCluster.ProxyURL = "http://proxy.example.com"
						gotErr = o.Validate()
						wantErrStr = "proxy URL is not allowed"
					})
					It("should report an error", AssertError())
				})

				Describe("when TLS server name is specified", func() {
					BeforeEach(func() {
						o.ShootCluster.TLSServerName = "custom.example.com"
						gotErr = o.Validate()
						wantErrStr = "tls-server-name is not allowed"
					})
					It("should report an error", AssertError())
				})

				Describe("when certificate authority data is empty", func() {
					BeforeEach(func() {
						o.ShootCluster.CertificateAuthorityData = []byte{}
						gotErr = o.Validate()
					})
					It("should report an error", func() {
						Expect(gotErr).To(HaveOccurred())
						Expect(gotErr.Error()).To(ContainSubstring("invalid certificate authority data"))
					})
				})

				Describe("when certificate authority data is malformed", func() {
					BeforeEach(func() {
						o.ShootCluster.CertificateAuthorityData = []byte("not-pem-data")
						gotErr = o.Validate()
					})
					It("should report an error", func() {
						Expect(gotErr).To(HaveOccurred())
						Expect(gotErr.Error()).To(ContainSubstring("invalid certificate authority data"))
					})
				})

				Describe("when certificate authority data has non-CERTIFICATE block", func() {
					BeforeEach(func() {
						o.ShootCluster.CertificateAuthorityData = sharedClientCert.PrivateKeyPEM
						gotErr = o.Validate()
					})
					It("should report an error", func() {
						Expect(gotErr).To(HaveOccurred())
						Expect(gotErr.Error()).To(ContainSubstring("invalid certificate authority data"))
					})
				})

				Describe("when certificate authority data has trailing garbage", func() {
					BeforeEach(func() {
						o.ShootCluster.CertificateAuthorityData = append(shootCaData, []byte("\ntrailing garbage")...)
						gotErr = o.Validate()
					})
					It("should report an error", func() {
						Expect(gotErr).To(HaveOccurred())
						Expect(gotErr.Error()).To(ContainSubstring("invalid certificate authority data"))
					})
				})

				Describe("when access level is not valid", func() {
					BeforeEach(func() {
						o.AccessLevel = "invalidAccessLevel"
						gotErr = o.Validate()
						wantErrStr = "invalid access level: invalidAccessLevel. Access level must be one of [auto admin viewer]"
					})
					It("should report an error", AssertError())
				})
			})
		})
	})

	Context("Certificate and Key Validation", func() {
		var clientCert *secrets.Certificate

		BeforeEach(func() {
			clientCert = sharedClientCert
		})

		Describe("validateClientCertificate", func() {
			It("should accept a valid certificate", func() {
				err := c.ValidateClientCertificate(clientCert.CertificatePEM)
				Expect(err).ToNot(HaveOccurred())
			})

			It("should reject data not starting with PEM BEGIN line", func() {
				err := c.ValidateClientCertificate([]byte("garbage-----BEGIN CERTIFICATE-----\n..."))
				Expect(err).To(MatchError("client certificate must start with a PEM BEGIN line"))
			})

			It("should reject data with trailing garbage after PEM block", func() {
				certWithTrailing := append(clientCert.CertificatePEM, []byte("\ngarbage data")...)
				err := c.ValidateClientCertificate(certWithTrailing)
				Expect(err).To(MatchError("client certificate must contain exactly one PEM block (unexpected data after END line)"))
			})

			It("should reject invalid PEM data", func() {
				err := c.ValidateClientCertificate([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----"))
				Expect(err).To(MatchError("client certificate must be a valid PEM-encoded certificate"))
			})

			It("should reject non-certificate data", func() {
				err := c.ValidateClientCertificate([]byte("not a certificate"))
				Expect(err).To(MatchError("client certificate must start with a PEM BEGIN line"))
			})
		})

		Describe("validateClientKey", func() {
			It("should accept a valid private key", func() {
				err := c.ValidateClientKey(clientCert.PrivateKeyPEM)
				Expect(err).ToNot(HaveOccurred())
			})

			It("should reject data not starting with PEM BEGIN line", func() {
				err := c.ValidateClientKey([]byte("garbage-----BEGIN RSA PRIVATE KEY-----\n..."))
				Expect(err).To(MatchError("client key must start with a PEM BEGIN line"))
			})

			It("should reject data with trailing garbage after PEM block", func() {
				keyWithTrailing := append(clientCert.PrivateKeyPEM, []byte("\ngarbage data")...)
				err := c.ValidateClientKey(keyWithTrailing)
				Expect(err).To(MatchError("client key must contain exactly one PEM block (unexpected data after END line)"))
			})

			It("should reject invalid PEM data", func() {
				err := c.ValidateClientKey([]byte("-----BEGIN RSA PRIVATE KEY-----\ninvalid\n-----END RSA PRIVATE KEY-----"))
				Expect(err).To(HaveOccurred())
				Expect(err).To(MatchError("client key must be a valid PEM-encoded key"))
			})

			It("should reject non-key data", func() {
				err := c.ValidateClientKey([]byte("not a key"))
				Expect(err).To(MatchError("client key must start with a PEM BEGIN line"))
			})
		})
	})

	Context("Cached certificate validation", func() {
		var (
			clientCert *secrets.Certificate
			storeKey   certificatecache.Key
			f          *TestFactory
			cmd        *cobra.Command
		)

		BeforeEach(func() {
			caHash, err := c.CertificateAuthorityHash(shootCaData)
			Expect(err).ToNot(HaveOccurred())

			storeKey = certificatecache.Key{
				ShootServer:                   "https://api.mycluster.myproject.foo",
				ShootCertificateAuthorityHash: caHash,
				ShootName:                     "mycluster",
				ShootNamespace:                "garden-myproject",
				GardenClusterIdentity:         "landscape-dev",
				AccessLevel:                   "auto",
			}

			f = &TestFactory{
				gardenClusterIdentity: "landscape-dev",
				homeDirectoy:          "/Users/foo",
				clock:                 newFakeClock(),
				store:                 newFakeStore(),
			}

			cmd = c.NewCmdGetClientCertificate(f, ioStreams)
			cmd.SetArgs([]string{})

			clientCert = sharedClientCert

			execInfo, err := json.Marshal(&v1ExecCredential)
			Expect(err).ToNot(HaveOccurred())
			Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())
		})

		AfterEach(func() {
			Expect(os.Unsetenv("KUBERNETES_EXEC_INFO")).To(Succeed())
		})

		It("should reject cached certificate with invalid format", func() {
			By("Storing invalid certificate in cache")

			invalidCert := append([]byte("garbage"), clientCert.CertificatePEM...)
			cachedCertificateSet := certificatecache.CertificateSet{
				ClientCertificateData: invalidCert,
				ClientKeyData:         clientCert.PrivateKeyPEM,
			}
			f.store.inMemory[storeKey] = struct {
				certificateSet *certificatecache.CertificateSet
				err            error
			}{
				certificateSet: &cachedCertificateSet,
				err:            nil,
			}

			By("executing the command")

			err := cmd.Execute()

			By("Expecting error about invalid cached certificate")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid cached certificate"))
			Expect(err.Error()).To(ContainSubstring("client certificate must start with a PEM BEGIN line"))
		})

		It("should reject cached certificate with trailing data", func() {
			By("Storing certificate with trailing data in cache")

			certWithTrailing := append(clientCert.CertificatePEM, []byte("\ntrailing garbage")...)
			cachedCertificateSet := certificatecache.CertificateSet{
				ClientCertificateData: certWithTrailing,
				ClientKeyData:         clientCert.PrivateKeyPEM,
			}
			f.store.inMemory[storeKey] = struct {
				certificateSet *certificatecache.CertificateSet
				err            error
			}{
				certificateSet: &cachedCertificateSet,
				err:            nil,
			}

			By("executing the command")

			err := cmd.Execute()

			By("Expecting error about invalid cached certificate")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid cached certificate"))
			Expect(err.Error()).To(ContainSubstring("must contain exactly one PEM block"))
		})

		It("should reject cached key with invalid format", func() {
			By("Storing invalid key in cache")

			invalidKey := append([]byte("garbage"), clientCert.PrivateKeyPEM...)
			cachedCertificateSet := certificatecache.CertificateSet{
				ClientCertificateData: clientCert.CertificatePEM,
				ClientKeyData:         invalidKey,
			}
			f.store.inMemory[storeKey] = struct {
				certificateSet *certificatecache.CertificateSet
				err            error
			}{
				certificateSet: &cachedCertificateSet,
				err:            nil,
			}

			By("executing the command")

			err := cmd.Execute()

			By("Expecting error about invalid cached key")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid cached client key"))
			Expect(err.Error()).To(ContainSubstring("client key must start with a PEM BEGIN line"))
		})

		It("should reject cached key with trailing data", func() {
			By("Storing key with trailing data in cache")

			keyWithTrailing := append(clientCert.PrivateKeyPEM, []byte("\ntrailing garbage")...)
			cachedCertificateSet := certificatecache.CertificateSet{
				ClientCertificateData: clientCert.CertificatePEM,
				ClientKeyData:         keyWithTrailing,
			}
			f.store.inMemory[storeKey] = struct {
				certificateSet *certificatecache.CertificateSet
				err            error
			}{
				certificateSet: &cachedCertificateSet,
				err:            nil,
			}

			By("executing the command")

			err := cmd.Execute()

			By("Expecting error about invalid cached key")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("invalid cached client key"))
			Expect(err.Error()).To(ContainSubstring("must contain exactly one PEM block"))
		})

		It("should not return a cached certificate when invoking with a different certificate authority", func() {
			By("Storing valid certificate in cache for the default CA")

			cachedCertificateSet := certificatecache.CertificateSet{
				ClientCertificateData: clientCert.CertificatePEM,
				ClientKeyData:         clientCert.PrivateKeyPEM,
			}
			f.store.inMemory[storeKey] = struct {
				certificateSet *certificatecache.CertificateSet
				err            error
			}{
				certificateSet: &cachedCertificateSet,
				err:            nil,
			}

			By("Invoking with a different CA in KUBERNETES_EXEC_INFO")

			differentCA := generateCaCert().CertificatePEM
			v1ExecCredential.Spec.Cluster.CertificateAuthorityData = differentCA
			execInfo, err := json.Marshal(&v1ExecCredential)
			Expect(err).ToNot(HaveOccurred())
			Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

			f.restClient = fakeKubeconfigRESTClient(expirationTime, nil, shootCaData, clientCert.CertificatePEM, clientCert.PrivateKeyPEM)

			Expect(cmd.ParseFlags([]string{"--expiration-seconds=42"})).To(Succeed())
			err = cmd.Execute()
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("your kubeconfig’s CA certificates don’t match those currently listed by Gardener for this Shoot"))
			Expect(f.store.findByKeyCalls).To(Equal(1))
		})
	})

	Context("Command execution", func() {
		var (
			clientCert *secrets.Certificate
			storeKey   certificatecache.Key
			f          *TestFactory
			cmd        *cobra.Command
			restClient *fake.RESTClient
		)

		BeforeEach(func() {
			caHash, err := c.CertificateAuthorityHash(shootCaData)
			Expect(err).ToNot(HaveOccurred())

			storeKey = certificatecache.Key{
				ShootServer:                   "https://api.mycluster.myproject.foo",
				ShootCertificateAuthorityHash: caHash,
				ShootName:                     "mycluster",
				ShootNamespace:                "garden-myproject",
				GardenClusterIdentity:         "landscape-dev",
				AccessLevel:                   "auto",
			}

			f = &TestFactory{
				gardenClusterIdentity: "landscape-dev",
				homeDirectoy:          "/Users/foo",
				clock:                 newFakeClock(),
				store:                 newFakeStore(),
			}

			cmd = c.NewCmdGetClientCertificate(f, ioStreams)
			cmd.SetArgs([]string{})

			clientCert = sharedClientCert

			restClient = fakeKubeconfigRESTClient(expirationTime, nil, shootCaData, clientCert.CertificatePEM, clientCert.PrivateKeyPEM)
		})

		Context("KUBERNETES_EXEC_INFO is set", func() {
			AfterEach(func() {
				Expect(os.Unsetenv("KUBERNETES_EXEC_INFO")).To(Succeed())
			})

			DescribeTable("Should distinguish unknown servers from CA mismatches",
				func(server string, expectedError string) {
					v1ExecCredential.Spec.Cluster.Server = server
					v1ExecCredential.Spec.Cluster.CertificateAuthorityData = generateCaCert().CertificatePEM
					execInfo, err := json.Marshal(&v1ExecCredential)
					Expect(err).ToNot(HaveOccurred())
					Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

					f.restClient = restClient

					Expect(cmd.ParseFlags([]string{"--expiration-seconds=42"})).To(Succeed())
					Expect(cmd.Execute()).To(MatchError(ContainSubstring(expectedError)))
					Expect(out.String()).To(BeEmpty())
				},
				Entry("reports an unknown server even when the CA also differs", "https://api.unknown.myproject.foo",
					"no matching Shoot endpoint found for server https://api.unknown.myproject.foo. Check that you’re using the correct, up-to-date Shoot kubeconfig."),
				Entry("explains how to recover from a CA mismatch", "https://api.mycluster.myproject.foo",
					"your kubeconfig’s CA certificates don’t match those currently listed by Gardener for this Shoot. Make sure you have the latest Shoot kubeconfig and try again."),
			)

			DescribeTable("Should return cached client certificate",
				func(version string, accessLevel string, execCredential interface{}) {
					By(fmt.Sprintf("using %s", version))

					execInfo, err := json.Marshal(execCredential)
					Expect(err).ToNot(HaveOccurred())
					Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

					// a rest client is not needed for this test
					f.restClient = nil

					By("Ensure valid certificate is found in certificate cache")

					cachedCertificateSet := certificatecache.CertificateSet{
						ClientCertificateData: clientCert.CertificatePEM,
						ClientKeyData:         clientCert.PrivateKeyPEM,
					}
					storeKey.AccessLevel = accessLevel
					f.store.inMemory[storeKey] = struct {
						certificateSet *certificatecache.CertificateSet
						err            error
					}{
						certificateSet: &cachedCertificateSet,
						err:            nil,
					}

					By("executing the command")
					Expect(cmd.ParseFlags([]string{
						fmt.Sprintf("--access-level=%s", accessLevel),
					})).To(Succeed())
					Expect(cmd.Execute()).To(Succeed())

					By("Expecting cached certificate to be printed to out buffer")
					Expect(out.String()).To(Equal(fmt.Sprintf(
						`{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/%s","spec":{"interactive":false},"status":{"expirationTimestamp":%q,"clientCertificateData":%q,"clientKeyData":%q}}
`,
						version,
						expirationTime.Format(time.RFC3339),
						string(clientCert.CertificatePEM),
						string(clientCert.PrivateKeyPEM),
					)))
					Expect(errOut.String()).To(BeEmpty())
				},
				Entry("v1beta1ExecCredential (admin)", "v1beta1", "admin", &v1beta1ExecCredential),
				Entry("v1ExecCredential (admin)", "v1", "admin", &v1ExecCredential),
				Entry("v1ExecCredential (viewer)", "v1", "viewer", &v1ExecCredential),
				Entry("v1ExecCredential (auto)", "v1", "auto", &v1ExecCredential),
			)

			It("should reuse a cached certificate after CA retirement only until certificate expiry", func() {
				execInfo, err := json.Marshal(&v1ExecCredential)
				Expect(err).ToNot(HaveOccurred())
				Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

				runCommand := func() (string, error) {
					streams, _, output, _ := util.NewTestIOStreams()
					command := c.NewCmdGetClientCertificate(f, streams)
					command.SetArgs([]string{"--expiration-seconds=42"})
					err := command.Execute()

					return output.String(), err
				}

				By("fetching and caching a credential before CA retirement")

				f.restClient = restClient
				cachedOutput, err := runCommand()
				Expect(err).ToNot(HaveOccurred())
				Expect(f.store.inMemory[storeKey].certificateSet).ToNot(BeNil())

				By("retiring the supplied CA in the authoritative bundle")

				newCA := generateCaCert().CertificatePEM
				requestCount := 0
				rotatedClient := fakeKubeconfigRESTClient(expirationTime, nil, newCA, clientCert.CertificatePEM, clientCert.PrivateKeyPEM)
				transport := rotatedClient.Client.Transport
				rotatedClient.Client = fake.CreateHTTPClient(func(req *http.Request) (*http.Response, error) {
					requestCount++
					return transport.RoundTrip(req)
				})
				f.restClient = rotatedClient

				By("returning the cached credential without an authoritative request before expiry")

				f.clock.fakeTime = expirationTime.Add(-time.Second)
				output, err := runCommand()
				Expect(err).ToNot(HaveOccurred())
				Expect(output).To(Equal(cachedOutput))
				Expect(requestCount).To(BeZero())

				By("rejecting the retired CA when the cached certificate expires")

				f.clock.fakeTime = expirationTime
				output, err = runCommand()
				Expect(err).To(MatchError(ContainSubstring("your kubeconfig’s CA certificates don’t match those currently listed by Gardener for this Shoot")))
				Expect(output).To(BeEmpty())
				Expect(requestCount).To(Equal(1))
			})

			DescribeTable("Should fetch the client certificate for v1 and v1beta1 ExecCredentials",
				func(version string, execCredential interface{}) {
					By(fmt.Sprintf("using %s", version))

					execInfo, err := json.Marshal(execCredential)
					Expect(err).ToNot(HaveOccurred())
					Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

					By("By using fake RESTClient")

					f.restClient = restClient

					By("executing the command")
					Expect(cmd.ParseFlags([]string{"--expiration-seconds=42"})).To(Succeed())
					Expect(cmd.Execute()).To(Succeed())

					By("Expecting certificate to be printed to out buffer")
					Expect(out.String()).To(Equal(fmt.Sprintf(
						`{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/%s","spec":{"interactive":false},"status":{"expirationTimestamp":%q,"clientCertificateData":%q,"clientKeyData":%q}}
`,
						version,
						expirationTime.Format(time.RFC3339),
						string(clientCert.CertificatePEM),
						string(clientCert.PrivateKeyPEM),
					)))
					Expect(errOut.String()).To(BeEmpty())

					By("Expecting certificate to be stored in cache")

					wantCertificateSet := certificatecache.CertificateSet{
						ClientCertificateData: clientCert.CertificatePEM,
						ClientKeyData:         clientCert.PrivateKeyPEM,
					}
					Expect(f.store.inMemory[storeKey]).To(Equal(struct {
						certificateSet *certificatecache.CertificateSet
						err            error
					}{
						certificateSet: &wantCertificateSet,
						err:            nil,
					}))
				},
				Entry("v1ExecCredential", "v1", &v1ExecCredential),
				Entry("v1beta1ExecCredential", "v1beta1", &v1beta1ExecCredential),
			)

			Context("CA rotation matching", Ordered, ContinueOnFailure, func() {
				var bundle func(ids []string) []byte

				BeforeAll(func() {
					oldCA := generateCaCert().CertificatePEM
					newCA := generateCaCert().CertificatePEM
					unknownCA := generateCaCert().CertificatePEM

					certificateAuthorities := map[string][]byte{
						"old":     oldCA,
						"new":     newCA,
						"unknown": unknownCA,
					}
					bundle = func(ids []string) []byte {
						var result []byte
						for _, id := range ids {
							result = append(result, certificateAuthorities[id]...)
						}

						return result
					}
				})

				DescribeTable("Should match invoking certificate authorities against the authoritative bundle",
					func(invokingCAIDs, authoritativeCAIDs []string, shouldSucceed bool) {
						v1ExecCredential.Spec.Cluster.CertificateAuthorityData = bundle(invokingCAIDs)
						execInfo, err := json.Marshal(&v1ExecCredential)
						Expect(err).ToNot(HaveOccurred())
						Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

						f.restClient = fakeKubeconfigRESTClient(
							expirationTime,
							nil,
							bundle(authoritativeCAIDs),
							clientCert.CertificatePEM,
							clientCert.PrivateKeyPEM,
						)

						Expect(cmd.ParseFlags([]string{"--expiration-seconds=42"})).To(Succeed())

						err = cmd.Execute()
						if shouldSucceed {
							Expect(err).ToNot(HaveOccurred())
							Expect(out.String()).ToNot(BeEmpty())
						} else {
							Expect(err).To(HaveOccurred())
							Expect(out.String()).To(BeEmpty())
						}
					},
					Entry("accepts the old CA during rotation", []string{"old"}, []string{"old", "new"}, true),
					Entry("accepts the new CA during rotation", []string{"new"}, []string{"old", "new"}, true),
					Entry("accepts the complete rotation bundle", []string{"old", "new"}, []string{"old", "new"}, true),
					Entry("accepts the complete rotation bundle in a different order", []string{"new", "old"}, []string{"old", "new"}, true),
					Entry("ignores duplicate certificates", []string{"old", "old"}, []string{"old", "new"}, true),
					Entry("rejects an unknown CA", []string{"unknown"}, []string{"old", "new"}, false),
					Entry("rejects a bundle containing an additional unknown CA", []string{"old", "unknown"}, []string{"old", "new"}, false),
					Entry("rejects the old CA after rotation", []string{"old"}, []string{"new"}, false),
					Entry("rejects a bundle that still contains the retired CA", []string{"old", "new"}, []string{"new"}, false),
				)
			})

			DescribeTable("Should fetch the client certificate for different access levels",
				func(accessLevel string, forbiddenPaths []string) {
					execInfo, err := json.Marshal(&v1ExecCredential)
					Expect(err).ToNot(HaveOccurred())
					Expect(os.Setenv("KUBERNETES_EXEC_INFO", string(execInfo))).To(Succeed())

					By("By using fake RESTClient")

					f.restClient = fakeKubeconfigRESTClient(expirationTime, forbiddenPaths, shootCaData, clientCert.CertificatePEM, clientCert.PrivateKeyPEM)

					By("executing the command")
					Expect(cmd.ParseFlags([]string{
						"--expiration-seconds=42",
						fmt.Sprintf("--access-level=%s", accessLevel),
					})).To(Succeed())
					Expect(cmd.Execute()).To(Succeed())

					By("Expecting certificate to be printed to out buffer")
					Expect(out.String()).To(Equal(fmt.Sprintf(
						`{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1","spec":{"interactive":false},"status":{"expirationTimestamp":%q,"clientCertificateData":%q,"clientKeyData":%q}}
`,
						expirationTime.Format(time.RFC3339),
						string(clientCert.CertificatePEM),
						string(clientCert.PrivateKeyPEM),
					)))
					Expect(errOut.String()).To(BeEmpty())

					By("Expecting certificate to be stored in cache")

					wantCertificateSet := certificatecache.CertificateSet{
						ClientCertificateData: clientCert.CertificatePEM,
						ClientKeyData:         clientCert.PrivateKeyPEM,
					}

					storeKey.AccessLevel = accessLevel
					Expect(f.store.inMemory[storeKey]).To(Equal(struct {
						certificateSet *certificatecache.CertificateSet
						err            error
					}{
						certificateSet: &wantCertificateSet,
						err:            nil,
					}))
				},
				Entry("admin should fetch admin credential", "admin", nil),
				Entry("viewer should fetch viewer credential", "viewer", nil),
				Entry("auto should fetch admin credential", "auto", nil),
				Entry("auto should fallback to viewer credential", "auto", []string{"/namespaces/garden-myproject/shoots/mycluster/adminkubeconfig"}),
			)
		})

		Context("KUBERNETES_EXEC_INFO is unset", func() {
			BeforeEach(func() {
				Expect(os.Unsetenv("KUBERNETES_EXEC_INFO")).To(Succeed())

				storeKey.ShootServer = ""
				storeKey.ShootCertificateAuthorityHash = ""
				f.store.inMemory[storeKey] = struct {
					certificateSet *certificatecache.CertificateSet
					err            error
				}{
					certificateSet: &certificatecache.CertificateSet{
						ClientCertificateData: clientCert.CertificatePEM,
						ClientKeyData:         clientCert.PrivateKeyPEM,
					},
				}
			})

			Context("with argument-only enabled", func() {
				BeforeEach(func() {
					if !c.IsInsecureArgumentOnlyAllowed() {
						Skip("requires insecureAllowArgumentOnly=true")
					}
				})

				It("should return a cached certificate", func() {
					args := []string{
						"--garden-cluster-identity=landscape-dev",
						"--name=mycluster",
						"--namespace=garden-myproject",
					}
					Expect(cmd.ParseFlags(args)).To(Succeed())

					Expect(cmd.Execute()).To(Succeed())
					Expect(out.String()).ToNot(BeEmpty())
					Expect(errOut.String()).To(ContainSubstring("WARNING: insecure argument-only mode is enabled"))
					Expect(errOut.String()).To(ContainSubstring("certificate authorities"))
					Expect(f.store.findByKeyCalls).To(Equal(1))
				})
			})

			Context("with argument-only disabled (default)", func() {
				BeforeEach(func() {
					if c.IsInsecureArgumentOnlyAllowed() {
						Skip("requires insecureAllowArgumentOnly=false")
					}
				})

				It("should reject missing exec info before cache lookup", func() {
					args := []string{
						"--garden-cluster-identity=landscape-dev",
						"--name=mycluster",
						"--namespace=garden-myproject",
					}
					Expect(cmd.ParseFlags(args)).To(Succeed())

					err := cmd.Execute()
					Expect(err).To(MatchError("failed to complete command options: KUBERNETES_EXEC_INFO env var is unset or empty"))
					Expect(out.String()).To(BeEmpty())
					Expect(f.store.findByKeyCalls).To(BeZero())
				})
			})
		})
	})
})

func fakeKubeconfigRESTClient(expirationTime time.Time, forbiddenPaths []string, clusterCAPEM, certPEM, keyPEM []byte) *fake.RESTClient {
	codecs := serializer.NewCodecFactory(clientgoscheme.Scheme)
	codec := codecs.LegacyCodec(authenticationv1alpha1.SchemeGroupVersion)

	certB64 := base64.StdEncoding.EncodeToString(certPEM)
	keyB64 := base64.StdEncoding.EncodeToString(keyPEM)
	clusterCAB64 := base64.StdEncoding.EncodeToString(clusterCAPEM)

	kubeconfigTemplate := `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: %s
    server: https://api.mycluster.myproject.foo
  name: shoot--myproject--mycluster
contexts:
- context:
    cluster: shoot--myproject--mycluster
    user: shoot--myproject--mycluster
  name: shoot--myproject--mycluster
current-context: shoot--myproject--mycluster
kind: Config
preferences: {}
users:
- name: shoot--myproject--mycluster
  user:
    client-certificate-data: %s
    client-key-data: %s
`
	kubeconfig := fmt.Sprintf(kubeconfigTemplate, clusterCAB64, certB64, keyB64)

	adminKubeconfigResponse := &authenticationv1alpha1.AdminKubeconfigRequest{
		Status: authenticationv1alpha1.AdminKubeconfigRequestStatus{
			Kubeconfig:          []byte(kubeconfig),
			ExpirationTimestamp: metav1.Time{Time: expirationTime},
		},
	}
	viewerKubeconfigResponse := &authenticationv1alpha1.ViewerKubeconfigRequest{
		Status: authenticationv1alpha1.ViewerKubeconfigRequestStatus{
			Kubeconfig:          []byte(kubeconfig),
			ExpirationTimestamp: metav1.Time{Time: expirationTime},
		},
	}

	return &fake.RESTClient{
		GroupVersion: struct {
			Group   string
			Version string
		}{Group: "", Version: "v1"},
		NegotiatedSerializer: codecs.WithoutConversion(),
		Client: fake.CreateHTTPClient(func(req *http.Request) (*http.Response, error) {
			for _, path := range forbiddenPaths {
				if req.URL.Path == path {
					return &http.Response{
						StatusCode: http.StatusForbidden,
						Header:     DefaultHeader(),
					}, nil
				}
			}

			switch req.Method {
			case "POST":
				switch req.URL.Path {
				case "/namespaces/garden-myproject/shoots/mycluster/adminkubeconfig":
					body := &authenticationv1alpha1.AdminKubeconfigRequest{}
					BodyIntoObj(codec, req.Body, body)

					wantExpirationSeconds := int64(42)
					Expect(body.Spec.ExpirationSeconds).To(Equal(&wantExpirationSeconds))

					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     DefaultHeader(),
						Body:       ObjBody(codec, adminKubeconfigResponse),
					}, nil
				case "/namespaces/garden-myproject/shoots/mycluster/viewerkubeconfig":
					body := &authenticationv1alpha1.ViewerKubeconfigRequest{}
					BodyIntoObj(codec, req.Body, body)

					wantExpirationSeconds := int64(42)
					Expect(body.Spec.ExpirationSeconds).To(Equal(&wantExpirationSeconds))

					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     DefaultHeader(),
						Body:       ObjBody(codec, viewerKubeconfigResponse),
					}, nil
				default:
					Fail(fmt.Sprintf("unexpected request: %#v\n%#v", req.URL, req))
					return nil, nil
				}
			default:
				Fail(fmt.Sprintf("unexpected request: %s %#v\n%#v", req.Method, req.URL, req))
				return nil, nil
			}
		}),
	}
}

func DefaultHeader() http.Header {
	header := http.Header{}
	header.Set("Content-Type", runtime.ContentTypeJSON)

	return header
}

func BodyIntoObj(codec runtime.Codec, rc io.ReadCloser, obj runtime.Object) {
	b, err := io.ReadAll(rc)
	Expect(err).ToNot(HaveOccurred())
	Expect(runtime.DecodeInto(codec, b, obj)).To(Succeed())
}

func ObjBody(codec runtime.Codec, obj runtime.Object) io.ReadCloser {
	return io.NopCloser(bytes.NewReader([]byte(runtime.EncodeOrDie(codec, obj))))
}

func generateClientCert(caCert *secrets.Certificate, validity time.Duration) *secrets.Certificate {
	csc := &secrets.CertificateSecretConfig{
		Name:         "foo",
		CommonName:   "foo",
		Organization: []string{"test"},
		CertType:     secrets.ClientCert,
		Validity:     &validity,
		SigningCA:    caCert,
	}
	cert, err := csc.GenerateCertificate()
	Expect(err).ToNot(HaveOccurred())

	return cert
}

func generateCaCert() *secrets.Certificate {
	csc := &secrets.CertificateSecretConfig{
		Name:       "ca-test",
		CommonName: "ca-test",
		CertType:   secrets.CACert,
	}
	caCertificate, err := csc.GenerateCertificate()
	Expect(err).ToNot(HaveOccurred())

	return caCertificate
}

type TestFactory struct {
	clock                 *fakeClock
	restClient            rest.Interface
	gardenClusterIdentity string
	homeDirectoy          string
	store                 *fakeStore
}

var _ util.Factory = &TestFactory{}

func (t *TestFactory) Clock() util.Clock {
	return t.clock
}

func (t *TestFactory) HomeDir() string {
	return t.homeDirectoy
}

func (t *TestFactory) RESTClient(gardenClusterIdentity string) (rest.Interface, error) {
	Expect(t.gardenClusterIdentity).To(Equal(gardenClusterIdentity))
	return t.restClient, nil
}

func (t *TestFactory) CertificateStore(_ string) store.Interface {
	return t.store
}

// fakeClock implements Clock interface.
type fakeClock struct {
	fakeTime time.Time
}

func (f *fakeClock) Now() time.Time {
	return f.fakeTime
}

func newFakeClock() *fakeClock {
	return &fakeClock{fakeTime: fakeNow()}
}

func fakeNow() time.Time {
	t, err := time.Parse(time.RFC3339, "2017-12-14T23:34:00.000Z")
	Expect(err).ToNot(HaveOccurred())

	return t
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		inMemory: make(map[certificatecache.Key]struct {
			certificateSet *certificatecache.CertificateSet
			err            error
		}),
	}
}

// fakeStore implements store.Interface interface.
type fakeStore struct {
	findByKeyCalls int
	inMemory       map[certificatecache.Key]struct {
		certificateSet *certificatecache.CertificateSet
		err            error
	}
}

var _ store.Interface = &fakeStore{}

func (s *fakeStore) FindByKey(key certificatecache.Key) (*certificatecache.CertificateSet, error) {
	s.findByKeyCalls++

	res, ok := s.inMemory[key]
	if !ok {
		return nil, errors.New("item not found")
	}

	return res.certificateSet, res.err
}

func (s *fakeStore) Save(key certificatecache.Key, certificateSet certificatecache.CertificateSet) error {
	res := s.inMemory[key]
	s.inMemory[key] = struct {
		certificateSet *certificatecache.CertificateSet
		err            error
	}{
		certificateSet: &certificateSet,
		err:            nil,
	}

	return res.err
}
