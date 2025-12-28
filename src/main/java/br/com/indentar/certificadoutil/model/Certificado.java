package br.com.indentar.certificadoutil.model;

import br.com.indentar.certificadoutil.exception.ExceptionKeyStore;
import br.com.indentar.certificadoutil.service.CertificadoService;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.Date;
import java.util.logging.Level;
import java.util.logging.Logger;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import org.apache.commons.io.FileUtils;


@Data
@AllArgsConstructor
@Builder
public class Certificado  {

    private byte[] conteudo;
    private String emitidoPara;
    private String aliasCert;
    private Date validoDe;
    private Date validoAte;
    private String senha;
    private String nomeArquivo;
    private String localArquivo;
    private java.security.KeyStore keyStore;
    private File fileTransient;

    public Certificado() {

    }


    public InputStream streamCertificado() {
        if (localArquivo == null || localArquivo.isEmpty()) {
            return new ByteArrayInputStream(this.conteudo);
        } else {
            File fileCert = new File(localArquivo);
            if (fileCert.exists()) {
                try {
                    return FileUtils.openInputStream(fileCert);
                } catch (IOException ex) {
                    Logger.getLogger(Certificado.class.getName()).log(Level.SEVERE, null, ex);
                }
            }
        }
        return null;
    }

    public boolean ativo() {
        Date hj = new Date();
        return validoAte.after(hj);
    }
    /**
     *
     * @return @throws keyStore.CertificadoService.ExceptionKeyStore
     */
    public java.security.KeyStore getKeyStore() throws ExceptionKeyStore {
        if (keyStore == null) {
            carregaKeyStore();
        }
        return keyStore;
    }

    /**
     * Carrega keystore de certificado já salvo e configurado no bando de dados
     *
     * @return @throws keyStore.CertificadoService.ExceptionKeyStore
     */
    private java.security.KeyStore carregaKeyStore() throws ExceptionKeyStore {
        this.keyStore = new CertificadoService(this).carregaKeyStore().getKeyStore();
        return this.keyStore;
    }

}


