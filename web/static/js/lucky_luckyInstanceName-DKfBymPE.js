function t(n){const e=n.trim();return!/[\p{Cc}\p{Zl}\p{Zp}]/u.test(e)&&new TextEncoder().encode(e).byteLength<=128}export{t as i};
