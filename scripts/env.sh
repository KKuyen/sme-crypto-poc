#!/bin/sh
# Tạo .env với mật khẩu lab ngẫu nhiên ở lần đầu; .env đã có thì chỉ bổ sung biến còn thiếu, không đổi giá trị cũ.
rnd() { od -An -tx1 -N16 /dev/urandom | tr -d ' \n'; }
umask 077
new=0; [ -f .env ] || { new=1; : > .env; }
while IFS= read -r l; do
  k=${l%%=*}
  case $l in
    \#*|"") [ $new = 1 ] && echo "$l" >> .env;;
    *) grep -q "^$k=" .env && continue
       case $l in
         MODE=*) echo "MODE=mitigated";;
         LAB_PASSWORD=CHANGE_ME) echo "LAB_PASSWORD=Lab-$(rnd | cut -c1-12)";;   # ngắn để gõ được khi demo
         *=CHANGE_ME) echo "${l%CHANGE_ME}$(rnd)";;
         *) echo "$l";;
       esac >> .env
       [ $new = 1 ] || echo "Đã thêm $k vào .env";;
  esac
done < .env.example
[ $new = 1 ] && echo "Đã tạo .env"
exit 0
