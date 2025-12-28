package br.com.indentar.certificadoutil.service;

import br.com.indentar.certificadoutil.exception.ExceptionKeyStore;
import br.com.indentar.certificadoutil.model.Certificado;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.Principal;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Enumeration;

/**
 *
 * @author indentar
 */
public class CertificadoService {

    private Certificado certificado;
    private InputStream inputStreamCertificado;
    private char[] senhaCertificado;
    private KeyStore keystore;

    /**
     * Para certificado já salvo no banco de dados, em que o conteúdo já está
     * salvo em bytes para carregar input stream
     *
     * @param certificado
     */
    public CertificadoService(Certificado certificado) {
        this.certificado = certificado;
        this.inputStreamCertificado = this.certificado.streamCertificado();
        this.senhaCertificado = this.certificado.getSenha().toCharArray();
    }

    /**
     * Usar construtor para certificado que não foi salvo no banco de dados.
     * <b> É necessário ter a senha estar atribuída no objeto certificado
     * transient.</b>
     *
     * @param inputStreamCertificado
     * @param certTransient certificado com senha
     */
    public CertificadoService(InputStream inputStreamCertificado, Certificado certTransient) {
        this.certificado = certTransient;
        this.inputStreamCertificado = inputStreamCertificado;
        if (certTransient.getSenha() != null) {
            this.senhaCertificado = certTransient.getSenha().toCharArray();
        }
    }

    public CertificadoService carregaKeyStore() {
        try {

            //Para JKS =>  KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            this.keystore = KeyStore.getInstance("pkcs12");
            if (this.senhaCertificado != null) {
                this.keystore.load(this.inputStreamCertificado, this.senhaCertificado);
            }
        } catch (KeyStoreException | IOException ex) {
            String msgAmigavel = "";
            if (ex.getMessage().contains("keystore password was incorrect")) {
                msgAmigavel += "Senha incorreta.";
            }
            throw new ExceptionKeyStore("Erro ao instanciar keyStore. " + msgAmigavel);
        } catch (NoSuchAlgorithmException ex) {
            throw new ExceptionKeyStore("Erro na verificação da integridade da chave "
                    + ex.getMessage(), ex);
        } catch (CertificateException ex) {
            throw new ExceptionKeyStore("Erro ao carregar o certificado na keyStore " + ex.getMessage(),
                    ex);
        }
        return this;
    }

    /**
     * Extrai as principais propriedades de um certificado digital e atribui no
     * objeto Certificado.
     *
     * @throws keyStore.CertificadoService.ExceptionKeyStore
     * @throws java.io.IOException
     */
    public void extraiInfoCertificado() throws ExceptionKeyStore, IOException {

        try {
            Enumeration<String> al = this.keystore.aliases();
            if (!al.hasMoreElements()) {
                throw new ExceptionKeyStore("Não foi possível carregar o certificado."
                        + "Não há mais elementos.Verifique se certificado não está corrompido."
                );
            }
            while (al.hasMoreElements()) {
                String aliasLocal = al.nextElement();
                if (this.keystore.containsAlias(aliasLocal)) {
                    X509Certificate cert = (X509Certificate) this.keystore.getCertificate(aliasLocal);
                    if (cert != null) {
                        this.certificado.setEmitidoPara(extractDN(cert.getSubjectDN()));
                        this.certificado.setAliasCert(aliasLocal);
                        this.certificado.setValidoDe(cert.getNotBefore());
                        this.certificado.setValidoAte(cert.getNotAfter());
                    }
                }
            }
        } catch (KeyStoreException ex) {
            throw new ExceptionKeyStore("KeyStore não foi inicializada.  "
                    + ex.getMessage(), ex);
        }

    }

    /**
     * Extrai as informações de titular do pfx como Razão Social e Cnpj.
     *
     * @param subjectDN
     * @return
     */
    private String extractDN(Principal subjectDN) {
        if (subjectDN != null) {
            String dn = subjectDN.toString();
            String[] splitDn = dn.split(",");
            for (String name : splitDn) {
                if (name.contains("CN")) {
                    String certName = name.replaceFirst("CN=", "");
                    return certName;
                }
            }

        }
        return null;
    }

    public static File fileTempCert(Certificado cert) throws IOException {
        String diretorioTempKeys = "keys";
        File directory = new File(diretorioTempKeys);
        String preffix = cert.getNomeArquivo();
        File temp = File.createTempFile(preffix, ".pfx", directory);
        return temp;
    }

    public KeyStore getKeyStore() {
        return this.keystore;
    }

}
