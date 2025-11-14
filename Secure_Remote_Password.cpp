#include <NTL/ZZ.h>
#include <openssl/sha.h>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <vector>

using namespace std;

//Fast modular exponentiation as implemented in the Public Key Cryptography Project
NTL::ZZ modExp(const NTL::ZZ &base_in, NTL::ZZ exp_in, const NTL::ZZ &mod){
    NTL::ZZ result = NTL::ZZ(1);
    NTL::ZZ base = base_in % mod;

    while (exp_in > 0) {
        if (NTL::IsOdd(exp_in)) {
            result = (result * base) % mod;
        }
        exp_in /= 2;
        base = (base * base) % mod;
    }
    return result;
}

int main() {

    /* #3
    a) The server will provide you with a password and salt. Use these values to calculate the hashed password x = H(salt || password)^1000.

    b) Using the hashed password and the B value sent by the pass-off server, calculate the public key g^b = B - k * g^x mod p.

    c) Calculate the values u = H(g^a || g^b) and H(p || g).

    d) Calculate shared key s = (g^b)^(a + u * x) mod p.
    */

    //Salt in hex given by server: "d1de246f"
    const std::string saltHex = "d1de246f";
    vector<unsigned char> salt(saltHex.length() / 2);
    for (size_t i = 0; i < salt.size(); ++i) {
        salt[i] = static_cast<unsigned char>(stoi(saltHex.substr(i * 2, 2), nullptr, 16));
    }

    //Password as given by server
    const std::string password = "theoastrological";

    //Concatenate salt and password
    vector<unsigned char> saltPassword(salt);
    saltPassword.insert(saltPassword.end(), password.begin(), password.end());

    //Hash salt and password
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(saltPassword.data(), saltPassword.size(), hash);

    //Convert to NTL::ZZ
    NTL::ZZ x = NTL::ZZ(0);
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        x = (x << 8) + NTL::ZZ(hash[i]);
    }

    //iterate the hash 1000 times
    for (int i = 1; i < 1000; ++i) {
        //Hash x again
        unsigned char hashIter[SHA256_DIGEST_LENGTH];
        //x is already in bytes form from SHA256, convert back
        unsigned char xBytes[SHA256_DIGEST_LENGTH];
        NTL::ZZ tmpX = x;
        
        // Convert x to array for SHA
        for (int j = SHA256_DIGEST_LENGTH - 1; j >= 0; --j) {
            xBytes[j] = static_cast<unsigned char>(NTL::conv<long>(tmpX % 256));
            tmpX /= 256;
        }
        
        SHA256(xBytes, SHA256_DIGEST_LENGTH, hashIter);

        //Convert back to NTL::ZZ
        x = NTL::ZZ(0);
        for (size_t j = 0; j < SHA256_DIGEST_LENGTH; ++j) {
            x = (x << 8) + NTL::ZZ(hashIter[j]);
        }
    }

    cout <<"Hashed password x: " << x << endl;

    //calculate k = H(p || g)
    const std::string pStr = "233000556327543348946447470779219175150430130236907257523476085501968599658761371268535640963004707302492862642690597042148035540759198167263992070601617519279204228564031769469422146187139698860509698350226540759311033166697559129871348428777658832731699421786638279199926610332604408923157248859637890960407";
    NTL::ZZ p;
    std::istringstream(pStr) >> p;

    const NTL::ZZ g = NTL::ZZ(5);

    //Convert p and g to bytes
    vector<unsigned char> pBytes;
    NTL::ZZ tmp = p;
    while (tmp > 0) {
        pBytes.insert(pBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    vector<unsigned char> gBytes;
    tmp = g;
    while (tmp > 0) {
        gBytes.insert(gBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    //Concatenate pBytes and gBytes
    vector<unsigned char> pg(pBytes);
    pg.insert(pg.end(), gBytes.begin(), gBytes.end());

    //Hash p || g
    unsigned char hashPG[SHA256_DIGEST_LENGTH];
    SHA256(pg.data(), pg.size(), hashPG);

    //Convert to NTL::ZZ
    NTL::ZZ k = NTL::ZZ(0);
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        k = (k << 8) + NTL::ZZ(hashPG[i]);
    }

    cout << "Computed k: " << k << endl;

    //Hardcoded B from server
    const std::string BStr = "105085601362720751044189765918166316772518782101065133834600655781393401907364084658675877877383042792983471912110827613139638579782039577473953861767326121688608113920540213759590371152563778796968253249258093139923031566049783700997374964325644603081523781905889915135980907818850219909673117673063762599186";
    NTL::ZZ B;
    std::istringstream(BStr) >> B;

    NTL::ZZ gx = modExp(g, x, p);

    NTL::ZZ gb = (B - (k * gx));

    //Ensure gb is positive
    gb = gb % p;
    if(gb < 0) {
        gb += p;
    }

    cout << "Computed g^b: " << gb << endl;

    //Hardcoded g^a from server
    const std::string gaStr = "139080554853968370253435753379639590500029132768716081740705538086241386927966753608200046960666779621908564561926607702708574435985952825875394221366079601598268429623348626038237597624388963531334768985229600557601764105583136274242678223878225855984295008929527530686781078451909959518215172661611914697390";
    NTL::ZZ ga;
    std::istringstream(gaStr) >> ga;

    //convert ga and bd to bytes
    vector<unsigned char> gaBytes;
    tmp = ga;
    while (tmp > 0) {
        gaBytes.insert(gaBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    vector<unsigned char> gbBytes;
    tmp = gb;
    while (tmp > 0) {
        gbBytes.insert(gbBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    //Concatenate gaBytes and gbBytes
    vector<unsigned char> gagb(gaBytes);
    gagb.insert(gagb.end(), gbBytes.begin(), gbBytes.end());

    //Hash g^a || g^b
    unsigned char hashU[SHA256_DIGEST_LENGTH];
    SHA256(gagb.data(), gagb.size(), hashU);

    NTL::ZZ u = NTL::ZZ(0);
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        u = (u << 8) + NTL::ZZ(hashU[i]);
    }

    cout << "Computed u: " << u << endl;

    //Calculated a from Diffe-Hellman
    const std::string aStr = "73162417343403848173548304640669614536060051227481252701223368706155326627360643970901999971585303453785647415962165311035883684993849081260688367524185802510583583642820734397120376204851651827608682859576725593421670345164268594433308690421096288992317436059827007762073502478623699811692364154774572074995";
    NTL::ZZ a;
    std::istringstream(aStr) >> a;

    NTL::ZZ exp = a + (u * x);
    NTL::ZZ s = modExp(gb, exp, p);

    cout << "Computed s: " << s << endl << endl;


    //#4 Calculate M1, the zero-knowledge proof that the client (you) knows the password.
    // M1 = H( H(p) XOR H(g) || H("cherna15") || salt || g^a || g^b || s )

    //Hash p
    unsigned char hashP[SHA256_DIGEST_LENGTH];

    pBytes.clear();
    tmp = p;
    while (tmp > 0) {
        pBytes.insert(pBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    SHA256(pBytes.data(), pBytes.size(), hashP);

    //Hash g
    unsigned char hashG[SHA256_DIGEST_LENGTH];

    gBytes.clear();
    tmp = g;
    while (tmp > 0) {
        gBytes.insert(gBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    SHA256(gBytes.data(), gBytes.size(), hashG);
    
    //XOR H(p) and H(g)
    unsigned char hashPXG[SHA256_DIGEST_LENGTH];
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        hashPXG[i] = hashP[i] ^ hashG[i];
    }

    //Hash "cherna15"
    const std::string netid = "cherna15";
    unsigned char hashNetID[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(netid.data()), netid.size(), hashNetID);

    //Convert s to bytes
    vector<unsigned char> sBytes;
    tmp = s;
    while (tmp > 0) {
        sBytes.insert(sBytes.begin(), static_cast<unsigned char>(NTL::conv<long>(tmp % 256)));
        tmp /= 256;
    }

    //Concatenate all parts of M1
    vector<unsigned char> M1Input;
    M1Input.insert(M1Input.end(), hashPXG, hashPXG + SHA256_DIGEST_LENGTH);
    M1Input.insert(M1Input.end(), hashNetID, hashNetID + SHA256_DIGEST_LENGTH);
    M1Input.insert(M1Input.end(), salt.begin(), salt.end());
    M1Input.insert(M1Input.end(), gaBytes.begin(), gaBytes.end());
    M1Input.insert(M1Input.end(), gbBytes.begin(), gbBytes.end());
    M1Input.insert(M1Input.end(), sBytes.begin(), sBytes.end());

    //Hash M1
    unsigned char M1[SHA256_DIGEST_LENGTH];
    SHA256(M1Input.data(), M1Input.size(), M1);

    //Print M1 in hex
    cout << "Computed M1: ";
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        cout << hex << setw(2) << setfill('0') << static_cast<int>(M1[i]);
    }
    cout << endl;

    //#5 Calculate M2 the zero-knowledge proof that the server knows the verifier
    // M2 = H( g^a || M1 || s )

    //Concatenate all parts of M2
    vector<unsigned char> M2Input;
    M2Input.insert(M2Input.end(), gaBytes.begin(), gaBytes.end());
    M2Input.insert(M2Input.end(), M1, M1 + SHA256_DIGEST_LENGTH);
    M2Input.insert(M2Input.end(), sBytes.begin(), sBytes.end());

    //Hash M2
    unsigned char M2[SHA256_DIGEST_LENGTH];
    SHA256(M2Input.data(), M2Input.size(), M2);

    //Print M2 in hex
    cout << "Computed M2: ";
    for (size_t i = 0; i < SHA256_DIGEST_LENGTH; ++i) {
        cout << hex << setw(2) << setfill('0') << static_cast<int>(M2[i]);
    }
    cout << endl;

    return 0;

}

