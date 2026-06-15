package com.example.api_gateway.utils;




import com.example.api_gateway.constants.Constants;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.util.Date;

@Component
public class JwtUtil {

    private final Environment environment;

    public JwtUtil(Environment environment) {
        this.environment = environment;
    }


    public  String extractUsername(String token) {
        return extractAllClaims(token).getSubject();
    }

    private SecretKey getSigningKey() {
        String secret = environment.getProperty(Constants.App_PROPERTIES.JWT_SECRET_KEY);
        return Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
    }

/*    public String generateToken(Integer userId) {

*//*        long expiry = Long.parseLong(
                environment.getProperty(Constants.App_PROPERTIES.JWT_EXPIRY_TOKEN)
        );*//*

        return Jwts.builder()
                .setSubject(String.valueOf(userId))
                .claim("roles"," userDto.getRoleId()")
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + 3600))
                .signWith(getSigningKey(), SignatureAlgorithm.HS256)
                .compact();
    }*/

    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder()
                    .setSigningKey(getSigningKey())
                    .build()
                    .parseClaimsJws(token);

            return true;
        } catch (JwtException | IllegalArgumentException e) {
            return false;
        }
    }



    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    private Date extractExpiration(String token) {
        return extractAllClaims(token).getExpiration(); // return extractAllClaims(token,Claims::getExpiration);
    }


    private Claims extractAllClaims(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)
                .getBody();
    }

    public String extractUserType(String token) {
        Claims claims = Jwts.parserBuilder()
                .setSigningKey(getSigningKey())
                .build()
                .parseClaimsJws(token)
                .getBody();

        return claims.get("userType", String.class);
    }
}
